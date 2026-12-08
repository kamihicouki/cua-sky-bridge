import Foundation

/// 上流 `cua-driver mcp` と拡張4ツールを透過多重化する MCP プロトコルハンドラ
public actor BridgeMultiplexer {
    public let upstream: UpstreamProcessSession
    private let offSpaceAX: OffSpaceAXService
    private let workspace: WorkspaceSessionService
    private let sessionID: String?
    private let activityRegistry: ClientActivityRegistry?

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
        activityRegistry: ClientActivityRegistry? = nil
    ) {
        self.upstream = upstream
        self.offSpaceAX = offSpaceAX
        self.workspace = workspace
        self.sessionID = sessionID
        self.activityRegistry = activityRegistry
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
            try? await upstream.sendNotification(message)
            return nil
        }

        do {
            switch method {
            case "initialize":
                if let sessionID {
                    let clientInfo = message["params"]?["clientInfo"]
                    let name = clientInfo?["name"]?.stringValue
                    let version = clientInfo?["version"]?.stringValue
                    activityRegistry?.updateClientInfo(
                        sessionID: sessionID,
                        clientName: name,
                        clientVersion: version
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
                let callID = UUID().uuidString
                if let sessionID, !toolName.isEmpty {
                    activityRegistry?.recordToolStart(sessionID: sessionID, toolName: toolName, callID: callID)
                }
                defer {
                    if let sessionID, !toolName.isEmpty {
                        activityRegistry?.recordToolFinish(sessionID: sessionID, toolName: toolName, callID: callID)
                    }
                }

                switch toolName {
                case "cua_sky_topology":
                    let res = await TopologyService.execute(arguments: args, upstream: upstream)
                    return JSONRPC.response(id: id, result: res)
                case "cua_sky_capture_display":
                    let res = await DisplayCaptureService.execute(arguments: args, upstream: upstream)
                    return JSONRPC.response(id: id, result: res)
                case "cua_sky_offspace_ax":
                    let res = await offSpaceAX.execute(arguments: args, upstream: upstream)
                    return JSONRPC.response(id: id, result: res)
                case "cua_sky_workspace":
                    let res = await workspace.execute(arguments: args, upstream: upstream)
                    return JSONRPC.response(id: id, result: res)
                default:
                    return try await upstream.forwardRequest(message)
                }

            default:
                if let sessionID {
                    activityRegistry?.recordActivity(sessionID: sessionID)
                }
                return try await upstream.forwardRequest(message)
            }
        } catch {
            return JSONRPC.error(id: id, code: -32603, message: "cua-sky-bridge internal error: \(error)")
        }
    }

    public func close() async {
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
