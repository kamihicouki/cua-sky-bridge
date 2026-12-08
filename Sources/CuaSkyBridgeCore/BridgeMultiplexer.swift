import Foundation

/// 上流 `cua-driver mcp` と拡張4ツールを透過多重化する MCP プロトコルハンドラ
public actor BridgeMultiplexer {
    private final class LockedInFlightTools: @unchecked Sendable {
        private let lock = NSLock()
        private var tools: [String: (toolName: String, arguments: JSONValue)] = [:]

        func insert(callID: String, toolName: String, arguments: JSONValue) {
            lock.withLock { tools[callID] = (toolName, arguments) }
        }

        func remove(callID: String) {
            _ = lock.withLock { tools.removeValue(forKey: callID) }
        }

        var isEmpty: Bool {
            lock.withLock { tools.isEmpty }
        }

        func snapshot() -> [(toolName: String, arguments: JSONValue)] {
            lock.withLock { Array(tools.values) }
        }
    }

    private final class AtomicFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var flagged = false

        func set() {
            lock.withLock { flagged = true }
        }

        var isSet: Bool {
            lock.withLock { flagged }
        }
    }

    nonisolated public let upstream: UpstreamProcessSession
    private let offSpaceAX: OffSpaceAXService
    private let workspace: WorkspaceSessionService
    private let sessionID: String?
    private let transport: String
    private let currentClientKey: String
    private var currentClientName: String
    private let initialUserAgent: String?
    private let initialRemoteAddress: String?
    private let activityRegistry: ClientActivityRegistry?
    private let accessControl: AccessControlService?
    private let auditLog: AuditLogStore?
    private let inFlightTools = LockedInFlightTools()
    private let cancelledFlag = AtomicFlag()

    public static let bridgeVersion = "0.1.0"

    private static let extraInstructions = """


    [cua-sky-bridge non-intrusive multi-Space & multi-display rules]
    - Never switch the user's active Space or activate/foreground apps unless explicitly requested.
    - Call `cua_sky_topology` first when locating windows across multiple displays or Spaces.
    - Route by `recommended_route`: `cua_window` -> `get_window_state`; `cua_browser_cdp` -> `get_browser_state`; `offspace_ax` -> `cua_sky_offspace_ax` (or `cua_sky_workspace` `stage_window` for virtual display isolation).
    - Use `cua_sky_capture_display` to capture any physical or virtual display by `display_id` (JPEG default for low token cost).
    """

    public static let extensionToolDefinitions: [JSONValue] = [
        .object([
            "name": .string("cua_sky_topology"),
            "description": .string("Enumerate all active physical/virtual displays, macOS Spaces, and all windows with their assigned display_id, space_ids, on_active_space, and recommended non-intrusive route (`cua_window`, `cua_browser_cdp`, `offspace_ax`, or `stage_to_agent_display`)."),
            "inputSchema": .object([
                "type": .string("object"),
                "additionalProperties": .bool(false),
                "properties": .object([
                    "app": .object([
                        "type": .string("string"),
                        "description": .string("Optional substring filter for app_name."),
                    ]),
                    "include_off_space": .object([
                        "type": .string("boolean"),
                        "description": .string("Include windows on inactive Spaces (default: true)."),
                    ]),
                    "session": .object([
                        "type": .string("string"),
                        "description": .string("Optional cua-driver session label."),
                    ]),
                ]),
            ]),
        ]),
        .object([
            "name": .string("cua_sky_capture_display"),
            "description": .string("Capture any physical or virtual display by display_id (primary, secondary, BetterDisplay, or agent_display) without switching Spaces. Defaults to compressed JPEG (max_dimension=1280, quality=80) for low token cost and returns global coordinate mapping metadata."),
            "inputSchema": .object([
                "type": .string("object"),
                "additionalProperties": .bool(false),
                "properties": .object([
                    "display_id": .object([
                        "type": .array([.string("integer"), .string("string")]),
                        "description": .string("Target display_id from cua_sky_topology, or 'primary' (default)."),
                    ]),
                    "format": .object([
                        "type": .string("string"),
                        "enum": .array([.string("jpeg"), .string("png")]),
                        "description": .string("Image encoding format (default: 'jpeg')."),
                    ]),
                    "quality": .object([
                        "type": .string("integer"),
                        "minimum": .int(1),
                        "maximum": .int(95),
                        "description": .string("JPEG quality 1-95 (default: 80)."),
                    ]),
                    "max_dimension": .object([
                        "type": .string("integer"),
                        "minimum": .int(0),
                        "description": .string("Cap long edge in pixels (default: 1280; 0 for native)."),
                    ]),
                    "out_file": .object([
                        "type": .string("string"),
                        "description": .string("Optional path to write image file instead of base64."),
                    ]),
                    "session": .object([
                        "type": .string("string"),
                        "description": .string("Optional cua-driver session label."),
                    ]),
                ]),
            ]),
        ]),
        .object([
            "name": .string("cua_sky_offspace_ax"),
            "description": .string("Inspect or act on native macOS windows residing on another Space without switching Spaces, using AXUIElement RemoteToken with strict CGWindowID verification."),
            "inputSchema": .object([
                "type": .string("object"),
                "additionalProperties": .bool(false),
                "required": .array([.string("action"), .string("pid"), .string("window_id")]),
                "properties": .object([
                    "action": .object([
                        "type": .string("string"),
                        "enum": .array([.string("inspect"), .string("perform"), .string("set_value")]),
                        "description": .string("Operation: inspect tree, perform AX action, or set_value."),
                    ]),
                    "pid": .object(["type": .string("integer"), "minimum": .int(1)]),
                    "window_id": .object(["type": .string("integer"), "minimum": .int(1)]),
                    "element_token": .object([
                        "type": .string("string"),
                        "description": .string("Snapshot element token (e.g. 'ax00000001:3') from inspect."),
                    ]),
                    "ax_action": .object([
                        "type": .string("string"),
                        "description": .string("For perform: AXPress (default), AXConfirm, AXCancel, AXShowMenu, AXPick."),
                    ]),
                    "value": .object([
                        "type": .string("string"),
                        "description": .string("For set_value: target string value."),
                    ]),
                    "query": .object([
                        "type": .string("string"),
                        "description": .string("For inspect: case-insensitive filter ('a|b' supported)."),
                    ]),
                    "max_depth": .object(["type": .string("integer"), "minimum": .int(1), "maximum": .int(25)]),
                    "max_elements": .object(["type": .string("integer"), "minimum": .int(1), "maximum": .int(1000)]),
                    "max_scan_id": .object(["type": .string("integer"), "minimum": .int(64), "maximum": .int(8192)]),
                    "include_window_screenshot": .object(["type": .string("boolean")]),
                ]),
            ]),
        ]),
        .object([
            "name": .string("cua_sky_workspace"),
            "description": .string("Idempotently manage an off-screen virtual display workspace (`agent_display`), optimize cua-driver cursor latency, and stage/restore windows off the user's physical screens."),
            "inputSchema": .object([
                "type": .string("object"),
                "additionalProperties": .bool(false),
                "required": .array([.string("action")]),
                "properties": .object([
                    "action": .object([
                        "type": .string("string"),
                        "enum": .array([.string("ensure"), .string("stage_window"), .string("restore_window"), .string("status")]),
                    ]),
                    "pid": .object(["type": .string("integer"), "minimum": .int(1)]),
                    "window_id": .object(["type": .string("integer"), "minimum": .int(1)]),
                    "width": .object(["type": .string("integer"), "minimum": .int(640)]),
                    "height": .object(["type": .string("integer"), "minimum": .int(480)]),
                    "name": .object(["type": .string("string")]),
                    "optimize_cursor": .object(["type": .string("boolean")]),
                    "session": .object(["type": .string("string")]),
                ]),
            ]),
        ]),
    ]

    public init(
        upstream: UpstreamProcessSession,
        offSpaceAX: OffSpaceAXService = .shared,
        workspace: WorkspaceSessionService = .shared,
        sessionID: String? = nil,
        transport: String = "stdio",
        initialClientKey: String? = nil,
        initialClientName: String? = nil,
        initialUserAgent: String? = nil,
        initialRemoteAddress: String? = nil,
        activityRegistry: ClientActivityRegistry? = nil,
        accessControl: AccessControlService? = nil,
        auditLog: AuditLogStore? = nil
    ) {
        self.upstream = upstream
        self.offSpaceAX = offSpaceAX
        self.workspace = workspace
        self.sessionID = sessionID
        self.transport = transport
        let fallbackName = initialClientName ?? transport
        self.currentClientName = fallbackName
        self.initialUserAgent = initialUserAgent
        self.initialRemoteAddress = initialRemoteAddress
        self.currentClientKey = initialClientKey ?? AccessControlService.makeVerifiedStdioClientKey(
            parentProcessName: nil,
            parentPID: getppid()
        )
        self.activityRegistry = activityRegistry
        self.accessControl = accessControl
        self.auditLog = auditLog
    }

    /// 1 件の JSON-RPC メッセージを処理する（Notification の場合は nil を返す）
    public func handleMessage(_ message: JSONValue) async -> JSONValue? {
        guard let method = message["method"]?.stringValue else {
            return nil
        }

        // id が無いメッセージは JSON-RPC Notification
        guard let id = message["id"] else {
            if let sessionID {
                activityRegistry?.recordActivity(sessionID: sessionID)
            }
            // tools/call や cua/driver/v1/exchange 等の要求専用メソッドが id 無しで来た場合、
            // Notification 経由での認可・監査バイパスを防ぐため上流へ転送せず破棄して監査へ記録する。
            if !method.hasPrefix("notifications/") {
                var targetTool = method
                if method == "tools/call" {
                    targetTool = message["params"]?["name"]?.stringValue ?? "tools/call"
                } else if method == "cua/driver/v1/exchange" {
                    let params = message["params"]
                    let env = params?["envelope"]?.objectValue != nil ? params?["envelope"] : params
                    targetTool = env?["tool"]?.stringValue
                        ?? env?["name"]?.stringValue
                        ?? env?["tool_name"]?.stringValue
                        ?? method
                }
                auditLog?.append(AuditLogEntry(
                    sessionID: sessionID ?? "-",
                    transport: transport,
                    clientKey: currentClientKey,
                    clientName: currentClientName,
                    toolName: targetTool,
                    durationMs: 0,
                    outcome: "blocked",
                    detail: "missing_request_id"
                ))
                return nil
            }
            if let abort = makeAbortChecker()(),
               !(abort == .paused && method == "notifications/initialized")
            {
                return nil
            }
            try? await upstream.sendNotification(message)
            return nil
        }

        do {
            switch method {
            case "initialize":
                let clientInfo = message["params"]?["clientInfo"]
                let infoName = clientInfo?["name"]?.stringValue
                let infoVer = clientInfo?["version"]?.stringValue
                // 自己申告の clientInfo.name は表示名のみ更新し、検証済み currentClientKey は変更しない
                if !AccessControlService.isGenericClientName(infoName),
                   let cleanName = ClientActivityRegistry.sanitize(infoName)
                {
                    currentClientName = cleanName
                }
                if let accessControl,
                   case .denied(let code, let msg) = accessControl.evaluateConnection(
                       clientKey: currentClientKey,
                       transport: transport,
                       displayName: currentClientName,
                       remoteAddress: initialRemoteAddress
                   )
                {
                    return JSONRPC.error(id: id, code: -32001, message: "[\(code)] \(msg)")
                }
                if let sessionID {
                    activityRegistry?.updateClientInfo(
                        sessionID: sessionID,
                        clientName: infoName,
                        clientVersion: infoVer
                    )
                }
                let upstreamResp = try await upstream.forwardRequest(message)
                return augmentInitializeResponse(upstreamResp)

            case "tools/list":
                if let sessionID {
                    activityRegistry?.recordActivity(sessionID: sessionID)
                }
                let upstreamResp = try await upstream.forwardRequest(message)
                return augmentToolsListResponse(upstreamResp)

            case "tools/call":
                let params = message["params"] ?? .object([:])
                let toolName = params["name"]?.stringValue ?? ""
                let args = params["arguments"] ?? .object([:])
                let abortChecker = makeAbortChecker(toolName: toolName, arguments: args)
                return try await handleAuthorizedToolExecution(
                    id: id,
                    toolName: toolName,
                    arguments: args,
                    asToolResultOnDeny: true
                ) {
                    switch toolName {
                    case "cua_sky_topology":
                        let res = await TopologyService.execute(
                            arguments: args,
                            upstream: upstream,
                            isAborted: abortChecker
                        )
                        return JSONRPC.response(id: id, result: res)
                    case "cua_sky_capture_display":
                        let res = await DisplayCaptureService.execute(
                            arguments: args,
                            upstream: upstream,
                            isAborted: abortChecker
                        )
                        return JSONRPC.response(id: id, result: res)
                    case "cua_sky_offspace_ax":
                        let res = await offSpaceAX.execute(
                            arguments: args,
                            upstream: upstream,
                            isAborted: abortChecker
                        )
                        return JSONRPC.response(id: id, result: res)
                    case "cua_sky_workspace":
                        let res = await workspace.execute(
                            arguments: args,
                            upstream: upstream,
                            isAborted: abortChecker
                        )
                        return JSONRPC.response(id: id, result: res)
                    default:
                        return try await upstream.forwardRequest(message)
                    }
                }

            case "cua/driver/v1/exchange":
                // cua-driver 0.73.x の入れ子 envelope（params.envelope）およびフラット形式の双方から操作対象を抽出して認可・監査する
                let params = message["params"] ?? .object([:])
                let envelope = params["envelope"] ?? params
                let operation = envelope["operation"]?.stringValue ?? ""
                let toolName = envelope["name"]?.stringValue ?? ""
                let effectiveName = operation == "call" ? toolName : "cua/driver/v1/exchange:\(operation)"
                let args = envelope["arguments"] ?? .object([:])
                return try await handleAuthorizedToolExecution(
                    id: id,
                    toolName: effectiveName,
                    arguments: args,
                    asToolResultOnDeny: false
                ) {
                    try await upstream.forwardRequest(message)
                }

            default:
                if let accessControl,
                   case .denied(let code, let msg) = accessControl.evaluateConnection(
                       clientKey: currentClientKey,
                       transport: transport,
                       displayName: currentClientName,
                       remoteAddress: initialRemoteAddress
                   )
                {
                    return JSONRPC.error(id: id, code: -32001, message: "[\(code)] \(msg)")
                }
                if let sessionID {
                    activityRegistry?.recordActivity(sessionID: sessionID)
                }
                return try await upstream.forwardRequest(message)
            }
        } catch {
            return JSONRPC.error(id: id, code: -32603, message: "cua-sky-bridge internal error: \(error)")
        }
    }

    /// ツール実行および envelope 実行で共有する認可チェック・稼働記録・監査ログ共通ラッパー
    private func handleAuthorizedToolExecution(
        id: JSONValue,
        toolName: String,
        arguments: JSONValue,
        asToolResultOnDeny: Bool,
        perform: () async throws -> JSONValue
    ) async throws -> JSONValue {
        if let accessControl,
           case .denied(let code, let msg) = accessControl.evaluateToolCall(
               sessionID: sessionID,
               clientKey: currentClientKey,
               toolName: toolName,
               arguments: arguments
           )
        {
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: 0,
                outcome: "blocked",
                detail: code
            ))
            if asToolResultOnDeny {
                let toolErr = JSONRPC.toolResult(
                    text: msg,
                    structuredContent: .object(["code": .string(code)]),
                    isError: true
                )
                return JSONRPC.response(id: id, result: toolErr)
            }
            return JSONRPC.error(id: id, code: -32001, message: "[\(code)] \(msg)")
        }

        let callID = UUID().uuidString
        inFlightTools.insert(callID: callID, toolName: toolName, arguments: arguments)
        if let accessControl {
            await upstream.setPauseChecker {
                accessControl.currentState().globalExecutionMode == .paused
            }
            let sid = sessionID
            let cKey = currentClientKey
            let flag = cancelledFlag
            await upstream.setToolDispatchGuard { dispatchedToolName, dispatchedArgs in
                if flag.isSet {
                    return .closed
                }
                if case .denied(let code, let msg) = accessControl.evaluateToolCall(
                    sessionID: sid,
                    clientKey: cKey,
                    toolName: dispatchedToolName,
                    arguments: dispatchedArgs
                ) {
                    switch code {
                    case "bridge_paused":
                        return .paused
                    case "bridge_read_only_mode", "client_read_only":
                        return .readOnlyAborted(stopConfirmed: true, detail: msg)
                    case "session_disconnected", "client_blocked", "client_approval_required":
                        flag.set()
                        return .closed
                    default:
                        return .readOnlyAborted(stopConfirmed: true, detail: msg)
                    }
                }
                return nil
            }
        }
        if let sessionID, !toolName.isEmpty {
            activityRegistry?.recordToolStart(sessionID: sessionID, toolName: toolName, callID: callID)
        }
        let policyMonitorTask: Task<Void, Never>? = accessControl.map { _ in
            Task.detached(priority: .utility) { [weak self] in
                while !Task.isCancelled {
                    self?.abortInFlightIfPolicyChanged()
                    try? await Task.sleep(for: .milliseconds(100))
                }
            }
        }
        defer {
            policyMonitorTask?.cancel()
            inFlightTools.remove(callID: callID)
            if let sessionID, !toolName.isEmpty {
                activityRegistry?.recordToolFinish(sessionID: sessionID, toolName: toolName, callID: callID)
            }
        }

        let startedNs = DispatchTime.now().uptimeNanoseconds
        do {
            let response = try await perform()
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            let outcomeInfo = Self.classifyAuditOutcome(response)
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: outcomeInfo.outcome,
                detail: outcomeInfo.detail
            ))
            return response
        } catch UpstreamError.paused {
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            let pauseMsg = "CuaSkyBridge が緊急一時停止（Pause）に切り替えられたため実行中の操作を中断しました。"
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: "blocked",
                detail: "bridge_paused"
            ))
            if asToolResultOnDeny {
                let toolErr = JSONRPC.toolResult(
                    text: pauseMsg,
                    structuredContent: .object([
                        "code": .string("bridge_paused"),
                        "stop_confirmed": .bool(true),
                    ]),
                    isError: true
                )
                return JSONRPC.response(id: id, result: toolErr)
            }
            return JSONRPC.error(id: id, code: -32001, message: "[bridge_paused] \(pauseMsg)")
        } catch UpstreamError.readOnlyAborted(let stopConfirmed, let detail) {
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            if stopConfirmed {
                let roMsg = "CuaSkyBridge が読み取り専用モード（Read-Only）へ切り替えられたため書き込み系の実行中操作を中断しました。"
                auditLog?.append(AuditLogEntry(
                    sessionID: sessionID ?? "-",
                    transport: transport,
                    clientKey: currentClientKey,
                    clientName: currentClientName,
                    toolName: toolName,
                    durationMs: elapsedMs,
                    outcome: "blocked",
                    detail: "bridge_read_only_mode"
                ))
                if asToolResultOnDeny {
                    let toolErr = JSONRPC.toolResult(
                        text: roMsg,
                        structuredContent: .object([
                            "code": .string("bridge_read_only_mode"),
                            "stop_confirmed": .bool(true),
                        ]),
                        isError: true
                    )
                    return JSONRPC.response(id: id, result: toolErr)
                }
                return JSONRPC.error(id: id, code: -32001, message: "[bridge_read_only_mode] \(roMsg)")
            }
            let unconfirmedMsg = "読み取り専用モードへの切替に伴い上流プロセスの停止を試みましたが確認できませんでした: \(detail)"
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: "error",
                detail: "bridge_read_only_unconfirmed: \(detail)"
            ))
            if asToolResultOnDeny {
                let abort = BridgeExecutionAbort(
                    code: "bridge_read_only_unconfirmed",
                    message: unconfirmedMsg,
                    extraFields: [
                        "stop_confirmed": .bool(false),
                        "detail": .string(detail),
                    ]
                )
                return JSONRPC.response(id: id, result: abort.toToolResult())
            }
            return JSONRPC.error(id: id, code: -32001, message: "[bridge_read_only_unconfirmed] \(unconfirmedMsg)")
        } catch UpstreamError.pausedUnconfirmed(let detail) {
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            let abort = BridgeExecutionAbort.pausedUnconfirmed(detail: detail)
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: "error",
                detail: "bridge_paused_unconfirmed: \(detail)"
            ))
            if asToolResultOnDeny {
                return JSONRPC.response(id: id, result: abort.toToolResult())
            }
            return JSONRPC.error(id: id, code: -32001, message: "[bridge_paused_unconfirmed] \(abort.message)")
        } catch UpstreamError.closed where cancelledFlag.isSet {
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            let abort = makeAbortChecker()() ?? BridgeExecutionAbort(
                code: "session_disconnected",
                message: "このセッションは管理者により切断されたため処理を中断しました。"
            )
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: "blocked",
                detail: abort.code
            ))
            if asToolResultOnDeny {
                return JSONRPC.response(id: id, result: abort.toToolResult())
            }
            return JSONRPC.error(id: id, code: -32001, message: "[\(abort.code)] \(abort.message)")
        } catch {
            let elapsedMs = Int((DispatchTime.now().uptimeNanoseconds - startedNs) / 1_000_000)
            auditLog?.append(AuditLogEntry(
                sessionID: sessionID ?? "-",
                transport: transport,
                clientKey: currentClientKey,
                clientName: currentClientName,
                toolName: toolName,
                durationMs: elapsedMs,
                outcome: "error",
                detail: "internal_error"
            ))
            throw error
        }
    }

    private func makeAbortChecker(
        toolName: String? = nil,
        arguments: JSONValue? = nil
    ) -> @Sendable () -> BridgeExecutionAbort? {
        let ac = accessControl
        let sid = sessionID
        let cKey = currentClientKey
        let flag = cancelledFlag
        return {
            if flag.isSet {
                return BridgeExecutionAbort(
                    code: "session_disconnected",
                    message: "このセッションは管理者により切断されたため処理を中断しました。"
                )
            }
            guard let ac else { return nil }
            if let toolName, let arguments {
                if case .denied(let code, let msg) = ac.evaluateToolCall(
                    sessionID: sid,
                    clientKey: cKey,
                    toolName: toolName,
                    arguments: arguments
                ) {
                    if code == "bridge_paused" {
                        return .paused
                    }
                    return BridgeExecutionAbort(code: code, message: msg)
                }
                return nil
            }
            if let sid, ac.isSessionDisconnected(sid) {
                return BridgeExecutionAbort(
                    code: "session_disconnected",
                    message: "このセッション（\(sid)）は管理者により切断されたため処理を中断しました。"
                )
            }
            let st = ac.currentState()
            if st.globalExecutionMode == .paused {
                return .paused
            }
            if let rule = st.rules[cKey] {
                if rule.decision == .deny {
                    return BridgeExecutionAbort(
                        code: "client_blocked",
                        message: "このクライアント（\(cKey)）はブロックされたため処理を中断しました。"
                    )
                }
                if rule.decision == .pending {
                    return BridgeExecutionAbort(
                        code: "client_approval_required",
                        message: "このクライアント（\(cKey)）は承認待ちのため処理を中断しました。"
                    )
                }
            } else if st.accessMode == .approvalRequired {
                return BridgeExecutionAbort(
                    code: "client_approval_required",
                    message: "このクライアント（\(cKey)）は未承認のため処理を中断しました。"
                )
            }
            return nil
        }
    }

    /// 通常 MCP 応答および入れ子 envelope 応答 (`result.result`) を正規化して監査結果を判定する
    private static func classifyAuditOutcome(_ response: JSONValue) -> (outcome: String, detail: String?) {
        let topResult = response["result"]
        let nestedResult = topResult?["result"]
        let code = topResult?["structuredContent"]?["code"]?.stringValue
            ?? nestedResult?["structuredContent"]?["code"]?.stringValue
        if let code, [
            "bridge_paused",
            "bridge_read_only_mode",
            "client_read_only",
            "session_disconnected",
            "client_blocked",
            "client_approval_required",
        ].contains(code) {
            return ("blocked", code)
        }
        if let code, (code == "bridge_paused_unconfirmed" || code == "bridge_read_only_unconfirmed") {
            let detail = topResult?["structuredContent"]?["detail"]?.stringValue
                ?? nestedResult?["structuredContent"]?["detail"]?.stringValue
            return ("error", detail.map { "\(code): \($0)" } ?? code)
        }

        let hasTopError = (response["error"] != nil && response["error"] != .null)
        let hasResultError = (topResult?["error"] != nil && topResult?["error"] != .null)
            || (topResult?["ok"]?.boolValue == false)
            || (topResult?["isError"]?.boolValue == true)
        let hasNestedError = (nestedResult?["isError"]?.boolValue == true)
            || (nestedResult?["error"] != nil && nestedResult?["error"] != .null)
            || (nestedResult?["ok"]?.boolValue == false)

        return (hasTopError || hasResultError || hasNestedError) ? ("error", nil) : ("ok", nil)
    }

    /// セッション切断・終了時にローカルの AX/ツール処理へ即時キャンセルを伝播する
    nonisolated public func cancelInFlight() {
        cancelledFlag.set()
        upstream.abortImmediatelyForDisconnect()
    }

    /// 緊急一時停止への切替時、Actor ロックを待たずに上流プロセスごと即時中断する
    nonisolated public func abortInFlightIfPaused() {
        guard !inFlightTools.isEmpty else { return }
        upstream.abortImmediatelyForPause()
    }

    /// 実行中の上流ツールに対する Pause / Read-Only / Disconnect ポリシー変化を検知して即時中断する
    nonisolated public func abortInFlightIfPolicyChanged() {
        let snapshot = inFlightTools.snapshot()
        guard !snapshot.isEmpty else { return }
        guard let accessControl else { return }
        let state = accessControl.currentState()
        if state.globalExecutionMode == .paused {
            upstream.abortImmediatelyForPause()
            return
        }
        if let sessionID, state.disconnectedSessionIDs[sessionID] != nil {
            cancelInFlight()
            return
        }
        for entry in snapshot {
            if case .denied(let code, _) = accessControl.evaluateToolCall(
                sessionID: sessionID,
                clientKey: currentClientKey,
                toolName: entry.toolName,
                arguments: entry.arguments
            ) {
                switch code {
                case "bridge_paused":
                    upstream.abortImmediatelyForPause()
                    return
                case "bridge_read_only_mode", "client_read_only":
                    let isGlobalReadOnly = (state.globalExecutionMode == .readOnly)
                    upstream.abortImmediatelyForReadOnly(stopSharedDaemon: isGlobalReadOnly)
                    return
                case "session_disconnected", "client_blocked", "client_approval_required":
                    cancelInFlight()
                    return
                default:
                    break
                }
            }
        }
    }

    public func close() async {
        cancelledFlag.set()
        await upstream.close()
    }

    // MARK: - Augmentation

    private func augmentInitializeResponse(_ resp: JSONValue) -> JSONValue {
        guard var obj = resp.objectValue,
              var result = obj["result"]?.objectValue else {
            return resp
        }
        let existingInstr = result["instructions"]?.stringValue ?? ""
        result["instructions"] = .string(existingInstr + Self.extraInstructions)
        obj["result"] = .object(result)
        return .object(obj)
    }

    private func augmentToolsListResponse(_ resp: JSONValue) -> JSONValue {
        guard var obj = resp.objectValue,
              var result = obj["result"]?.objectValue,
              var tools = result["tools"]?.arrayValue else {
            return resp
        }
        let existingNames = Set(tools.compactMap { $0["name"]?.stringValue })
        for ext in Self.extensionToolDefinitions {
            if let name = ext["name"]?.stringValue, !existingNames.contains(name) {
                tools.append(ext)
            }
        }
        result["tools"] = .array(tools)
        obj["result"] = .object(result)
        return .object(obj)
    }
}
