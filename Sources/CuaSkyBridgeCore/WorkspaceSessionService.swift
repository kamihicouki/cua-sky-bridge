import ApplicationServices
import CoreGraphics
import Foundation

/// 仮想ディスプレイ（agent_display）作業領域の冪等管理サービス
public actor WorkspaceSessionService {
    public struct WindowFrame: Codable, Sendable, Equatable {
        public let pid: Int
        public let windowID: UInt32
        public let x: Double
        public let y: Double
        public let width: Double
        public let height: Double

        public func toJSON() -> JSONValue {
            .object([
                "pid": .int(Int64(pid)),
                "window_id": .int(Int64(windowID)),
                "x": .double(x),
                "y": .double(y),
                "width": .double(width),
                "height": .double(height),
            ])
        }
    }

    private var stagedOriginalFrames: [UInt32: WindowFrame] = [:]
    private let stateFileURL: URL

    public init(stateFileURL: URL? = nil) {
        if let stateFileURL {
            self.stateFileURL = stateFileURL
        } else {
            let cacheRoot = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
            self.stateFileURL = cacheRoot.appendingPathComponent("staged_windows.json")
        }
        if let data = try? Data(contentsOf: self.stateFileURL),
           let decoded = try? JSONDecoder().decode([String: WindowFrame].self, from: data) {
            var restored: [UInt32: WindowFrame] = [:]
            for (k, v) in decoded {
                if let wid = UInt32(k) {
                    restored[wid] = v
                }
            }
            self.stagedOriginalFrames = restored
        }
    }

    public func execute(arguments: JSONValue, upstream: UpstreamCaller) async -> JSONValue {
        let action = (arguments["action"]?.stringValue ?? "status").lowercased()
        let session = arguments["session"]?.stringValue

        switch action {
        case "ensure":
            return await handleEnsure(arguments: arguments, session: session, upstream: upstream)
        case "stage_window":
            return await handleStageWindow(arguments: arguments, session: session, upstream: upstream)
        case "restore_window":
            return await handleRestoreWindow(arguments: arguments, session: session, upstream: upstream)
        case "status":
            return await handleStatus(session: session, upstream: upstream)
        default:
            return JSONRPC.toolResult(
                text: "Unsupported action '\(action)'. Use 'ensure', 'stage_window', 'restore_window', or 'status'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
    }

    // MARK: - Handlers

    private func handleEnsure(arguments: JSONValue, session: String?, upstream: UpstreamCaller) async -> JSONValue {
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
            _ = try? await upstream.callTool(name: "set_config", arguments: .object(cfgArgs))
        }

        do {
            let display = try await ensureVirtualDisplay(
                width: width,
                height: height,
                name: name,
                session: session,
                upstream: upstream
            )
            return JSONRPC.toolResult(
                text: "Virtual display ready: id=\(display.displayID) (\(Int(display.width))x\(Int(display.height)) at \(Int(display.x)),\(Int(display.y))).",
                structuredContent: .object([
                    "display": display.toJSON(),
                    "cursor_optimized": .bool(optimizeCursor),
                ])
            )
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to ensure virtual display: \(error)",
                structuredContent: .object(["code": .string("workspace_ensure_failed")]),
                isError: true
            )
        }
    }

    private func handleStageWindow(arguments: JSONValue, session: String?, upstream: UpstreamCaller) async -> JSONValue {
        guard let pid = arguments["pid"]?.intValue, pid > 0,
              let widInt = arguments["window_id"]?.intValue, widInt > 0 else {
            return JSONRPC.toolResult(
                text: "Missing required 'pid' and 'window_id'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
        let wid = UInt32(widInt)

        do {
            let display = try await ensureVirtualDisplay(
                width: 1920,
                height: 1080,
                name: "Agent Desktop",
                session: session,
                upstream: upstream
            )
            guard let current = try await fetchWindowFrame(pid: pid, windowID: wid, session: session, upstream: upstream) else {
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

            if stagedOriginalFrames[wid] == nil {
                stagedOriginalFrames[wid] = current
                persistState()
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
            let moveResp = try await upstream.callTool(name: "set_window_frame", arguments: .object(frameArgs))
            if moveResp["isError"]?.boolValue == true {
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
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to stage window \(wid): \(error)",
                structuredContent: .object(["code": .string("stage_failed")]),
                isError: true
            )
        }
    }

    private func handleRestoreWindow(arguments: JSONValue, session: String?, upstream: UpstreamCaller) async -> JSONValue {
        guard let pid = arguments["pid"]?.intValue, pid > 0,
              let widInt = arguments["window_id"]?.intValue, widInt > 0 else {
            return JSONRPC.toolResult(
                text: "Missing required 'pid' and 'window_id'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
        let wid = UInt32(widInt)

        guard let original = stagedOriginalFrames[wid] else {
            return JSONRPC.toolResult(
                text: "No saved original frame for window_id=\(wid); nothing to restore (idempotent).",
                structuredContent: .object([
                    "already_restored": .bool(true),
                    "window_id": .int(Int64(wid)),
                ])
            )
        }

        var frameArgs: [String: JSONValue] = [
            "pid": .int(Int64(pid)),
            "window_id": .int(Int64(wid)),
            "x": .double(original.x),
            "y": .double(original.y),
            "width": .double(original.width),
            "height": .double(original.height),
        ]
        if let session, !session.isEmpty {
            frameArgs["session"] = .string(session)
        }

        do {
            let moveResp = try await upstream.callTool(name: "set_window_frame", arguments: .object(frameArgs))
            if moveResp["isError"]?.boolValue == true {
                return moveResp
            }
            stagedOriginalFrames.removeValue(forKey: wid)
            persistState()
            return JSONRPC.toolResult(
                text: "Restored window \(wid) to (\(Int(original.x)), \(Int(original.y)), \(Int(original.width))x\(Int(original.height))).",
                structuredContent: .object([
                    "already_restored": .bool(false),
                    "restored_frame": original.toJSON(),
                ])
            )
        } catch {
            return JSONRPC.toolResult(
                text: "Failed to restore window \(wid): \(error)",
                structuredContent: .object(["code": .string("restore_failed")]),
                isError: true
            )
        }
    }

    private func handleStatus(session: String?, upstream: UpstreamCaller) async -> JSONValue {
        var listArgs: [String: JSONValue] = ["action": .string("list")]
        if let session, !session.isEmpty {
            listArgs["session"] = .string(session)
        }
        let adResp = try? await upstream.callTool(name: "agent_display", arguments: .object(listArgs))
        let displays = adResp?["structuredContent"]?["displays"] ?? .array([])
        let cfgResp = try? await upstream.callTool(name: "get_config", arguments: .object([:]))
        let cfg = cfgResp?["structuredContent"] ?? .null
        let stagedArr = stagedOriginalFrames.values.sorted(by: { $0.windowID < $1.windowID }).map { $0.toJSON() }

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
        upstream: UpstreamCaller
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
        guard let did = v["display_id"]?.intValue else { return nil }
        return VirtualDisplayInfo(
            displayID: UInt32(did),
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
            if w["window_id"]?.intValue == Int(windowID),
               let b = w["bounds"] {
                return WindowFrame(
                    pid: pid,
                    windowID: windowID,
                    x: b["x"]?.doubleValue ?? 0,
                    y: b["y"]?.doubleValue ?? 0,
                    width: b["width"]?.doubleValue ?? 800,
                    height: b["height"]?.doubleValue ?? 600
                )
            }
        }
        return nil
    }

    private func persistState() {
        var dict: [String: WindowFrame] = [:]
        for (k, v) in stagedOriginalFrames {
            dict[String(k)] = v
        }
        guard let data = try? JSONEncoder().encode(dict) else { return }
        let dir = stateFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? data.write(to: stateFileURL, options: .atomic)
    }
}
