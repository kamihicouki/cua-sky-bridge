import ApplicationServices
import CoreGraphics
import Darwin
import Foundation

/// 仮想ディスプレイ（agent_display）作業領域の冪等管理サービス
/// セッション間や再起動時の整合性を保つため、状態ファイルをファイルロック付きで同期し、
/// システム起動時刻（kern.boottime）と PID を照合して誤復元を防ぐ。
public actor WorkspaceSessionService {
    public static let shared = WorkspaceSessionService()

    public struct WindowFrame: Codable, Sendable, Equatable {
        public let pid: Int
        public let windowID: UInt32
        public let x: Double
        public let y: Double
        public let width: Double
        public let height: Double
        public let bootTimeSec: Int64?

        public init(
            pid: Int,
            windowID: UInt32,
            x: Double,
            y: Double,
            width: Double,
            height: Double,
            bootTimeSec: Int64?
        ) {
            self.pid = pid
            self.windowID = windowID
            self.x = x
            self.y = y
            self.width = width
            self.height = height
            self.bootTimeSec = bootTimeSec
        }

        public func toJSON() -> JSONValue {
            var obj: [String: JSONValue] = [
                "pid": .int(Int64(pid)),
                "window_id": .int(Int64(windowID)),
                "x": .double(x),
                "y": .double(y),
                "width": .double(width),
                "height": .double(height),
            ]
            if let bootTimeSec {
                obj["boot_time_sec"] = .int(bootTimeSec)
            }
            return .object(obj)
        }
    }

    private final class StateLockRegistry: @unchecked Sendable {
        static let shared = StateLockRegistry()
        private let guardLock = NSLock()
        private var locks: [String: NSLock] = [:]

        func lock(forPath path: String) -> NSLock {
            guardLock.withLock {
                if let existing = locks[path] {
                    return existing
                }
                let created = NSLock()
                locks[path] = created
                return created
            }
        }
    }

    private actor WindowMutationGate {
        static let shared = WindowMutationGate()
        private var busyKeys: Set<String> = []
        private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]

        func acquire(key: String) async {
            while busyKeys.contains(key) {
                await withCheckedContinuation { cont in
                    waiters[key, default: []].append(cont)
                }
            }
            busyKeys.insert(key)
        }

        func release(key: String) {
            busyKeys.remove(key)
            if var list = waiters[key], !list.isEmpty {
                let next = list.removeFirst()
                if list.isEmpty {
                    waiters.removeValue(forKey: key)
                } else {
                    waiters[key] = list
                }
                next.resume()
            }
        }
    }

    private let stateFileURL: URL
    private let lockFileURL: URL
    private let currentBootTimeSec: Int64
    private let inProcessLock: NSLock
    private let resolvedStatePath: String

    public init(stateFileURL: URL? = nil, currentBootTimeSec: Int64? = nil) {
        if let stateFileURL {
            self.stateFileURL = stateFileURL
        } else {
            let cacheRoot = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
            self.stateFileURL = cacheRoot.appendingPathComponent("staged_windows.json")
        }
        let resolvedPath = self.stateFileURL.standardizedFileURL.path
        self.resolvedStatePath = resolvedPath
        self.lockFileURL = self.stateFileURL.appendingPathExtension("lock")
        self.currentBootTimeSec = currentBootTimeSec ?? Self.readSystemBootTimeSec()
        self.inProcessLock = StateLockRegistry.shared.lock(forPath: resolvedPath)
    }

    private func withWindowGate<T>(windowID: UInt32, _ body: () async -> T) async -> T {
        let gateKey = "\(resolvedStatePath):\(windowID)"
        await WindowMutationGate.shared.acquire(key: gateKey)
        let result = await body()
        await WindowMutationGate.shared.release(key: gateKey)
        return result
    }

    public func execute(
        arguments: JSONValue,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)? = nil
    ) async -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let action = (arguments["action"]?.stringValue ?? "status").lowercased()
        let session = arguments["session"]?.stringValue

        switch action {
        case "ensure":
            return await handleEnsure(arguments: arguments, session: session, upstream: upstream, isAborted: isAborted)
        case "stage_window":
            return await handleStageWindow(arguments: arguments, session: session, upstream: upstream, isAborted: isAborted)
        case "restore_window":
            return await handleRestoreWindow(arguments: arguments, session: session, upstream: upstream, isAborted: isAborted)
        case "status":
            return await handleStatus(session: session, upstream: upstream, isAborted: isAborted)
        default:
            return JSONRPC.toolResult(
                text: "Unsupported action '\(action)'. Use 'ensure', 'stage_window', 'restore_window', or 'status'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
    }

    /// 現在仮想ディスプレイに退避されている有効ウィンドウ一覧を返す
    public func listStagedWindows() -> [WindowFrame] {
        (try? withLockedFrames { frames in
            Array(frames.values).sorted { $0.windowID < $1.windowID }
        }) ?? []
    }

    /// 退避されている全ウィンドウを Accessibility API 経由で元の画面座標へ戻す
    public func restoreAllStagedWindows() async -> (restored: Int, failed: Int) {
        let frames = listStagedWindows()
        var restored = 0
        var failed = 0

        for snapshot in frames {
            let outcome: Int = await withWindowGate(windowID: snapshot.windowID) {
                // 並行して再退避・復元が起きた場合に古い座標で上書きしないようゲート取得後に再取得する
                guard let latest = (try? withLockedFrames { $0[snapshot.windowID] }) else {
                    return 0
                }
                let pid = pid_t(latest.pid)
                // 既に終了済みのプロセスなら一致する場合のみ掃除する
                if Darwin.kill(pid, 0) != 0 && errno == ESRCH {
                    _ = try? withLockedFrames { frames in
                        if frames[latest.windowID] == latest {
                            frames.removeValue(forKey: latest.windowID)
                        }
                    }
                    return 0
                }

                // 別 Space 上のウィンドウも RemoteToken フォールバック込みで解決し、位置・サイズを復元する
                let ok = await OffSpaceAXService.shared.setWindowFrame(
                    pid: pid,
                    windowID: latest.windowID,
                    x: latest.x,
                    y: latest.y,
                    width: latest.width,
                    height: latest.height
                )
                guard ok else {
                    // 位置またはサイズ復元に失敗した場合は再試行できるよう記録を残す
                    return -1
                }

                _ = try? withLockedFrames { frames in
                    if frames[latest.windowID] == latest {
                        frames.removeValue(forKey: latest.windowID)
                    }
                }
                return 1
            }

            if outcome == 1 {
                restored += 1
            } else if outcome < 0 {
                failed += 1
            }
        }
        return (restored, failed)
    }

    // MARK: - Handlers

    private func handleEnsure(
        arguments: JSONValue,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        let width = max(arguments["width"]?.intValue ?? 1920, 640)
        let height = max(arguments["height"]?.intValue ?? 1080, 480)
        let name = arguments["name"]?.stringValue ?? "Agent Desktop"
        let optimizeCursor = arguments["optimize_cursor"]?.boolValue ?? true

        if optimizeCursor {
            var cfgArgs: [String: JSONValue] = [
                "cursor.float": .string("off"),
                "cursor.motion.timing": .string("native"),
            ]
            if let session, !session.isEmpty {
                cfgArgs["session"] = .string(session)
            }
            do {
                _ = try await upstream.callTool(name: "set_config", arguments: .object(cfgArgs))
            } catch let err as UpstreamError {
                if let abort = err.toAbort(using: isAborted) {
                    return abort.toToolResult()
                }
            } catch {
                // カーソル設定最適化の失敗は致命的ではないため続行する
            }
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
        }

        do {
            let display = try await ensureVirtualDisplay(
                width: width,
                height: height,
                name: name,
                session: session,
                upstream: upstream,
                isAborted: isAborted
            )
            return JSONRPC.toolResult(
                text: "Virtual display ready: id=\(display.displayID) (\(Int(display.width))x\(Int(display.height)) at \(Int(display.x)),\(Int(display.y))).",
                structuredContent: .object([
                    "display": display.toJSON(),
                    "cursor_optimized": .bool(optimizeCursor),
                ])
            )
        } catch let abortErr as LocalAbortError {
            return abortErr.abort.toToolResult()
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                return abort.toToolResult()
            }
            return JSONRPC.toolResult(
                text: "Failed to ensure virtual display: \(err)",
                structuredContent: .object(["code": .string("workspace_ensure_failed")]),
                isError: true
            )
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to ensure virtual display: \(error)",
                structuredContent: .object(["code": .string("workspace_ensure_failed")]),
                isError: true
            )
        }
    }

    private func handleStageWindow(
        arguments: JSONValue,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        guard let pid = arguments["pid"]?.intValue, pid > 0,
              let widInt = arguments["window_id"]?.intValue,
              let wid = UInt32(exactly: widInt), wid > 0 else {
            return JSONRPC.toolResult(
                text: "Missing or invalid 'pid' and 'window_id'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }

        return await withWindowGate(windowID: wid) {
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            return await performStageWindow(pid: pid, wid: wid, session: session, upstream: upstream, isAborted: isAborted)
        }
    }

    private struct LocalAbortError: Error {
        let abort: BridgeExecutionAbort
    }

    private func performStageWindow(
        pid: Int,
        wid: UInt32,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        var insertedNewRecord = false
        var attemptedMove = false
        do {
            let display = try await ensureVirtualDisplay(
                width: 1920,
                height: 1080,
                name: "Agent Desktop",
                session: session,
                upstream: upstream,
                isAborted: isAborted
            )
            let fetchedFrame = try await fetchWindowFrame(pid: pid, windowID: wid, session: session, upstream: upstream)
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            guard let current = fetchedFrame else {
                return JSONRPC.toolResult(
                    text: "Window pid=\(pid), window_id=\(wid) not found in list_windows.",
                    structuredContent: .object(["code": .string("window_not_found")]),
                    isError: true
                )
            }

            let vRect = CGRect(x: display.x, y: display.y, width: display.width, height: display.height)
            let wCenter = CGPoint(x: current.x + current.width / 2.0, y: current.y + current.height / 2.0)
            if vRect.contains(wCenter) {
                return JSONRPC.toolResult(
                    text: "Window \(wid) is already staged inside virtual display \(display.displayID) (idempotent).",
                    structuredContent: .object([
                        "already_staged": .bool(true),
                        "display": display.toJSON(),
                        "frame": current.toJSON(),
                    ])
                )
            }

            // 保存に成功したことを確認してからウィンドウを移動する（保存失敗時は退避を中止する）
            do {
                try withLockedFrames { frames in
                    if let existing = frames[wid], existing.pid == pid {
                        return
                    }
                    frames[wid] = current
                    insertedNewRecord = true
                }
            } catch {
                return JSONRPC.toolResult(
                    text: "Failed to persist original window frame before staging: \(error.localizedDescription)",
                    structuredContent: .object(["code": .string("stage_state_persist_failed")]),
                    isError: true
                )
            }

            let targetW = max(320.0, min(current.width, display.width - 80.0))
            let targetH = max(240.0, min(current.height, display.height - 80.0))
            let targetX = display.x + 40.0
            let targetY = display.y + 40.0

            var frameArgs: [String: JSONValue] = [
                "pid": .int(Int64(pid)),
                "window_id": .int(Int64(wid)),
                "x": .double(targetX),
                "y": .double(targetY),
                "width": .double(targetW),
                "height": .double(targetH),
            ]
            if let session, !session.isEmpty {
                frameArgs["session"] = .string(session)
            }
            if let abort = isAborted?() {
                if insertedNewRecord {
                    _ = try? withLockedFrames { frames in
                        if frames[wid]?.pid == pid {
                            frames.removeValue(forKey: wid)
                        }
                    }
                }
                return abort.toToolResult()
            }
            attemptedMove = true
            let moveResp = try await upstream.callTool(name: "set_window_frame", arguments: .object(frameArgs))
            if moveResp["isError"]?.boolValue == true {
                if insertedNewRecord {
                    _ = try? withLockedFrames { frames in
                        if frames[wid]?.pid == pid {
                            frames.removeValue(forKey: wid)
                        }
                    }
                }
                return moveResp
            }

            return JSONRPC.toolResult(
                text: "Staged window \(wid) onto virtual display \(display.displayID) at (\(Int(targetX)), \(Int(targetY)), \(Int(targetW))x\(Int(targetH))).",
                structuredContent: .object([
                    "already_staged": .bool(false),
                    "display": display.toJSON(),
                    "original_frame": current.toJSON(),
                    "staged_frame": .object([
                        "x": .double(targetX),
                        "y": .double(targetY),
                        "width": .double(targetW),
                        "height": .double(targetH),
                    ]),
                ])
            )
        } catch let abortErr as LocalAbortError {
            if insertedNewRecord && !attemptedMove {
                _ = try? withLockedFrames { frames in
                    if frames[wid]?.pid == pid {
                        frames.removeValue(forKey: wid)
                    }
                }
            }
            return abortErr.abort.toToolResult()
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                // ウィンドウ移動を試行した後の緊急停止では実移動済みの可能性があるため元座標レコードを保持する
                if insertedNewRecord && !attemptedMove {
                    _ = try? withLockedFrames { frames in
                        if frames[wid]?.pid == pid {
                            frames.removeValue(forKey: wid)
                        }
                    }
                }
                return abort.toToolResult()
            }
            return JSONRPC.toolResult(
                text: "Failed to stage window \(wid): \(err)",
                structuredContent: .object(["code": .string("stage_failed")]),
                isError: true
            )
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to stage window \(wid): \(error)",
                structuredContent: .object(["code": .string("stage_failed")]),
                isError: true
            )
        }
    }

    private func handleRestoreWindow(
        arguments: JSONValue,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        guard let pid = arguments["pid"]?.intValue, pid > 0,
              let widInt = arguments["window_id"]?.intValue,
              let wid = UInt32(exactly: widInt), wid > 0 else {
            return JSONRPC.toolResult(
                text: "Missing or invalid 'pid' and 'window_id'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }

        return await withWindowGate(windowID: wid) {
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            return await performRestoreWindow(pid: pid, wid: wid, session: session, upstream: upstream, isAborted: isAborted)
        }
    }

    private func performRestoreWindow(
        pid: Int,
        wid: UInt32,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {

        // ディスクから最新状態を同期読み込み（古い起動世代は自動失効済み）
        let saved = (try? withLockedFrames { $0[wid] }) ?? nil

        guard let original = saved else {
            return JSONRPC.toolResult(
                text: "No valid saved original frame for window_id=\(wid); nothing to restore (idempotent).",
                structuredContent: .object([
                    "already_restored": .bool(true),
                    "window_id": .int(Int64(wid)),
                ])
            )
        }

        // 所有者 PID の厳密一致を確認（window ID 再利用による別アプリ誤操作を防止）
        guard original.pid == pid else {
            return JSONRPC.toolResult(
                text: "Safety refusal: saved frame for window_id=\(wid) belongs to pid=\(original.pid), not requested pid=\(pid).",
                structuredContent: .object([
                    "code": .string("window_owner_mismatch"),
                    "window_id": .int(Int64(wid)),
                    "saved_pid": .int(Int64(original.pid)),
                    "requested_pid": .int(Int64(pid)),
                ]),
                isError: true
            )
        }

        // 実機上のウィンドウ一覧でも該当 (pid, window_id) が現在存在することを確認
        do {
            guard try await fetchWindowFrame(pid: pid, windowID: wid, session: session, upstream: upstream) != nil else {
                return JSONRPC.toolResult(
                    text: "Window pid=\(pid), window_id=\(wid) is no longer open; cannot restore.",
                    structuredContent: .object([
                        "code": .string("window_not_found"),
                        "window_id": .int(Int64(wid)),
                        "pid": .int(Int64(pid)),
                    ]),
                    isError: true
                )
            }

            var frameArgs: [String: JSONValue] = [
                "pid": .int(Int64(original.pid)),
                "window_id": .int(Int64(wid)),
                "x": .double(original.x),
                "y": .double(original.y),
                "width": .double(original.width),
                "height": .double(original.height),
            ]
            if let session, !session.isEmpty {
                frameArgs["session"] = .string(session)
            }

            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            let moveResp = try await upstream.callTool(name: "set_window_frame", arguments: .object(frameArgs))
            if moveResp["isError"]?.boolValue == true {
                return moveResp
            }

            try? withLockedFrames { frames in
                if frames[wid]?.pid == pid {
                    frames.removeValue(forKey: wid)
                }
            }
            return JSONRPC.toolResult(
                text: "Restored window \(wid) to (\(Int(original.x)), \(Int(original.y)), \(Int(original.width))x\(Int(original.height))).",
                structuredContent: .object([
                    "already_restored": .bool(false),
                    "restored_frame": original.toJSON(),
                ])
            )
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                return abort.toToolResult()
            }
            return JSONRPC.toolResult(
                text: "Failed to restore window \(wid): \(err)",
                structuredContent: .object(["code": .string("restore_failed")]),
                isError: true
            )
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to restore window \(wid): \(error)",
                structuredContent: .object(["code": .string("restore_failed")]),
                isError: true
            )
        }
    }

    private func handleStatus(
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        var listArgs: [String: JSONValue] = ["action": .string("list")]
        if let session, !session.isEmpty {
            listArgs["session"] = .string(session)
        }
        var adResp: JSONValue?
        var cfgResp: JSONValue?
        do {
            adResp = try await upstream.callTool(name: "agent_display", arguments: .object(listArgs))
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                return abort.toToolResult()
            }
        } catch {}
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        do {
            cfgResp = try await upstream.callTool(name: "get_config", arguments: .object([:]))
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                return abort.toToolResult()
            }
        } catch {}
        let displays = adResp?["structuredContent"]?["displays"] ?? .array([])
        let cfg = cfgResp?["structuredContent"] ?? .null

        let currentFrames = (try? withLockedFrames { $0 }) ?? [:]
        let stagedArr = currentFrames.values.sorted(by: { $0.windowID < $1.windowID }).map { $0.toJSON() }

        let bridgeAX = AXIsProcessTrusted()
        let bridgeScreen = CGPreflightScreenCaptureAccess()

        let summary: JSONValue = .object([
            "agent_displays": displays,
            "staged_windows": .array(stagedArr),
            "bridge_permissions": .object([
                "accessibility": .bool(bridgeAX),
                "screen_recording": .bool(bridgeScreen),
            ]),
            "cua_driver_config": cfg,
        ])

        return JSONRPC.toolResult(
            text: "Virtual displays: \(displays.arrayValue?.count ?? 0), Staged windows: \(stagedArr.count), Bridge TCC (AX=\(bridgeAX), Screen=\(bridgeScreen)).",
            structuredContent: summary
        )
    }

    // MARK: - Helpers

    private struct VirtualDisplayInfo: Sendable {
        let displayID: UInt32
        let x: Double
        let y: Double
        let width: Double
        let height: Double

        func toJSON() -> JSONValue {
            .object([
                "display_id": .int(Int64(displayID)),
                "x": .double(x),
                "y": .double(y),
                "width": .double(width),
                "height": .double(height),
            ])
        }
    }

    private func ensureVirtualDisplay(
        width: Int,
        height: Int,
        name: String,
        session: String?,
        upstream: UpstreamCaller,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)? = nil
    ) async throws -> VirtualDisplayInfo {
        var listArgs: [String: JSONValue] = ["action": .string("list")]
        if let session, !session.isEmpty {
            listArgs["session"] = .string(session)
        }
        let listResp = try await upstream.callTool(name: "agent_display", arguments: .object(listArgs))
        if let first = listResp["structuredContent"]?["displays"]?.arrayValue?.first,
           let parsed = parseVirtualDisplay(first) {
            return parsed
        }
        if let abort = isAborted?() {
            throw LocalAbortError(abort: abort)
        }

        var createArgs: [String: JSONValue] = [
            "action": .string("create"),
            "width": .int(Int64(width)),
            "height": .int(Int64(height)),
            "name": .string(name),
        ]
        if let session, !session.isEmpty {
            createArgs["session"] = .string(session)
        }
        let createResp = try await upstream.callTool(name: "agent_display", arguments: .object(createArgs))
        if let sc = createResp["structuredContent"], let parsed = parseVirtualDisplay(sc) {
            return parsed
        }
        if let sc = createResp["structuredContent"]?["display"], let parsed = parseVirtualDisplay(sc) {
            return parsed
        }
        throw NSError(domain: "WorkspaceSessionService", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "agent_display create returned unexpected payload"
        ])
    }

    private func parseVirtualDisplay(_ v: JSONValue) -> VirtualDisplayInfo? {
        guard let rawID = v["display_id"]?.intValue,
              let did = UInt32(exactly: rawID) else { return nil }
        return VirtualDisplayInfo(
            displayID: did,
            x: v["x"]?.doubleValue ?? 0,
            y: v["y"]?.doubleValue ?? 0,
            width: v["width"]?.doubleValue ?? 1920,
            height: v["height"]?.doubleValue ?? 1080
        )
    }

    private func fetchWindowFrame(
        pid: Int,
        windowID: UInt32,
        session: String?,
        upstream: UpstreamCaller
    ) async throws -> WindowFrame? {
        var args: [String: JSONValue] = ["pid": .int(Int64(pid))]
        if let session, !session.isEmpty {
            args["session"] = .string(session)
        }
        let resp = try await upstream.callTool(name: "list_windows", arguments: .object(args))
        guard let wins = resp["structuredContent"]?["windows"]?.arrayValue else { return nil }
        for w in wins {
            if let rawWID = w["window_id"]?.intValue,
               UInt32(exactly: rawWID) == windowID,
               let b = w["bounds"] {
                return WindowFrame(
                    pid: pid,
                    windowID: windowID,
                    x: b["x"]?.doubleValue ?? 0,
                    y: b["y"]?.doubleValue ?? 0,
                    width: b["width"]?.doubleValue ?? 800,
                    height: b["height"]?.doubleValue ?? 600,
                    bootTimeSec: currentBootTimeSec
                )
            }
        }
        return nil
    }

    /// 同一プロセス内排他ロック + プロセス間 fcntl ロックの二重排他で永続ファイルを同期更新する
    private func withLockedFrames<T>(_ body: (inout [UInt32: WindowFrame]) -> T) throws -> T {
        try inProcessLock.withLock {
            let dir = stateFileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

            let lockFD = Darwin.open(lockFileURL.path, O_CREAT | O_RDWR, 0o600)
            if lockFD >= 0 {
                var lock = Darwin.flock()
                lock.l_type = Int16(F_WRLCK)
                lock.l_whence = Int16(SEEK_SET)
                lock.l_start = 0
                lock.l_len = 0
                _ = fcntl(lockFD, F_SETLKW, &lock)
            }
            defer {
                if lockFD >= 0 {
                    var unlock = Darwin.flock()
                    unlock.l_type = Int16(F_UNLCK)
                    unlock.l_whence = Int16(SEEK_SET)
                    unlock.l_start = 0
                    unlock.l_len = 0
                    _ = fcntl(lockFD, F_SETLKW, &unlock)
                    Darwin.close(lockFD)
                }
            }

            var frames: [UInt32: WindowFrame] = [:]
            var prunedStale = false
            if let data = try? Data(contentsOf: stateFileURL),
               let decoded = try? JSONDecoder().decode([String: WindowFrame].self, from: data) {
                for (k, v) in decoded {
                    guard let wid = UInt32(k) else { continue }
                    // システム再起動前の古いレコードや bootTimeSec 欠落レコードは失効させる
                    if let bt = v.bootTimeSec, bt == currentBootTimeSec {
                        frames[wid] = v
                    } else {
                        prunedStale = true
                    }
                }
            }

            let before = frames
            let result = body(&frames)
            if prunedStale || frames != before {
                var dict: [String: WindowFrame] = [:]
                for (k, v) in frames {
                    dict[String(k)] = v
                }
                let data = try JSONEncoder().encode(dict)
                try data.write(to: stateFileURL, options: .atomic)
            }
            return result
        }
    }

    public static func readSystemBootTimeSec() -> Int64 {
        var bt = timeval()
        var size = MemoryLayout<timeval>.size
        if sysctlbyname("kern.boottime", &bt, &size, nil, 0) == 0 {
            return Int64(bt.tv_sec)
        }
        return 0
    }
}
