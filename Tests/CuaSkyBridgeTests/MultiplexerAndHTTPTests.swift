import CoreGraphics
import Darwin
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import CuaSkyBridgeCore

@Suite("MCP多重化・認証HTTPブリッジ結合テスト")
struct MultiplexerAndHTTPTests {
    /// テスト用の一時ディレクトリにモック上流 MCP Python スクリプトを作成する
    private static func makeMockUpstreamScript() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let scriptURL = dir.appendingPathComponent("mock_cua_mcp.py")
        let script = """
        import json, sys, time

        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                # Notification
                continue
            mid = msg["id"]
            method = msg.get("method")
            if method == "initialize":
                resp = {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "serverInfo": {"name": "mock-cua-driver", "version": "0.73.3"},
                        "instructions": "base instructions"
                    }
                }
            elif method == "tools/list":
                resp = {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {
                        "tools": [
                            {"name": "list_windows", "description": "mock", "inputSchema": {"type": "object"}},
                            {"name": "check_permissions", "description": "mock", "inputSchema": {"type": "object"}}
                        ]
                    }
                }
            elif method == "tools/call":
                params = msg.get("params", {})
                tname = params.get("name")
                if tname == "check_permissions":
                    res = {"content": [{"type": "text", "text": "ok"}], "structuredContent": {"accessibility": True, "screen_recording": True}}
                elif tname == "agent_display":
                    res = {"content": [{"type": "text", "text": "0"}], "structuredContent": {"displays": []}}
                elif tname == "list_windows":
                    res = {"content": [{"type": "text", "text": "0"}], "structuredContent": {"windows": []}}
                elif tname == "set_config":
                    res = {"content": [{"type": "text", "text": "ok"}], "structuredContent": {"ok": True}}
                else:
                    res = {"content": [{"type": "text", "text": f"called {tname}"}]}
                resp = {"jsonrpc": "2.0", "id": mid, "result": res}
            else:
                resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
            sys.stdout.write(json.dumps(resp) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)
        return scriptURL
    }

    @Test("トークンファイルのパーミッション0600強制と定数時間比較")
    func bearerTokenValidation() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-tok-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let tokURL = dir.appendingPathComponent("token")
        let validToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-"
        try validToken.write(to: tokURL, atomically: true, encoding: .ascii)

        // 0644 では拒否される
        chmod(tokURL.path, 0o644)
        #expect(throws: BearerAuth.TokenFileError.self) {
            _ = try BearerAuth.loadValidatedToken(atPath: tokURL.path)
        }

        // 0600 では受理される
        chmod(tokURL.path, 0o600)
        let loaded = try BearerAuth.loadValidatedToken(atPath: tokURL.path)
        #expect(loaded == validToken)
        #expect(BearerAuth.constantTimeEquals(loaded, validToken) == true)
        #expect(BearerAuth.constantTimeEquals(loaded, validToken + "x") == false)
    }

    @Test("BridgeMultiplexerがtools/listをマージし拡張ツールをローカル実行する")
    func multiplexerMergesToolsAndRoutesLocalCalls() async throws {
        let scriptURL = try Self.makeMockUpstreamScript()
        defer { try? FileManager.default.removeItem(at: scriptURL.deletingLastPathComponent()) }

        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptURL.path])
        let mux = BridgeMultiplexer(upstream: upstream)

        let initResp = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2025-11-25")]),
        ]))
        let instr = initResp?["result"]?["instructions"]?.stringValue ?? ""
        #expect(instr.contains("cua_sky_topology"))

        let listResp = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("tools/list"),
        ]))
        let tools = listResp?["result"]?["tools"]?.arrayValue ?? []
        let names = Set(tools.compactMap { $0["name"]?.stringValue })
        #expect(names.contains("list_windows"))
        #expect(names.contains("cua_sky_topology"))
        #expect(names.contains("cua_sky_capture_display"))
        #expect(names.contains("cua_sky_offspace_ax"))
        #expect(names.contains("cua_sky_workspace"))

        // ローカルの topology ツール実行（内部 RPC 呼び出しを含め ID 衝突しないこと）
        let topoResp = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("cua_sky_topology"),
                "arguments": .object([:]),
            ]),
        ]))
        #expect(topoResp?["id"] == .int(3))
        #expect(topoResp?["result"]?["structuredContent"]?["displays"]?.arrayValue != nil)

        await mux.close()
    }

    @Test("HTTPBridgeServerの認証・Origin拒否・client.py互換セッションライフサイクル")
    func httpBridgeLifecycleAndAuth() async throws {
        let scriptURL = try Self.makeMockUpstreamScript()
        defer { try? FileManager.default.removeItem(at: scriptURL.deletingLastPathComponent()) }

        let token = "test_token_value_1234567890_ABCDEFGHIJ"
        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path]
        )
        try server.start()
        let port = server.boundPort
        #expect(port > 0)

        let baseURL = URL(string: "http://127.0.0.1:\(port)")!
        let session = URLSession(configuration: .ephemeral)

        // 1. /healthz は認証不要で 200
        let (hData, hResp) = try await session.data(from: baseURL.appendingPathComponent("healthz"))
        #expect((hResp as? HTTPURLResponse)?.statusCode == 200)
        #expect(String(data: hData, encoding: .utf8)?.contains("ok") == true)

        // 2. トークン無しの /mcp は 401
        var unauthReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        unauthReq.httpMethod = "POST"
        unauthReq.httpBody = Data("{}".utf8)
        let (_, unauthResp) = try await session.data(for: unauthReq)
        #expect((unauthResp as? HTTPURLResponse)?.statusCode == 401)

        // 3. Origin ヘッダ付きは 403
        var originReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        originReq.httpMethod = "POST"
        originReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        originReq.setValue("https://evil.example", forHTTPHeaderField: "Origin")
        originReq.httpBody = Data("{}".utf8)
        let (_, originResp) = try await session.data(for: originReq)
        #expect((originResp as? HTTPURLResponse)?.statusCode == 403)

        // 4. initialize -> 200 + Mcp-Session-Id
        var initReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#.utf8)
        let (initData, initHttpResp) = try await session.data(for: initReq)
        let initHTTP = initHttpResp as! HTTPURLResponse
        #expect(initHTTP.statusCode == 200)
        let mcpSessionID = initHTTP.value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!mcpSessionID.isEmpty)
        let initJSON = try JSONValue.parse(data: initData)
        #expect(initJSON["result"]?["serverInfo"]?["name"]?.stringValue == "mock-cua-driver")

        // 5. notifications/initialized -> 202 Accepted (client.py 互換)
        var notifReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        notifReq.httpMethod = "POST"
        notifReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        notifReq.setValue(mcpSessionID, forHTTPHeaderField: "Mcp-Session-Id")
        notifReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        notifReq.httpBody = Data(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.utf8)
        let (_, notifHttpResp) = try await session.data(for: notifReq)
        #expect((notifHttpResp as? HTTPURLResponse)?.statusCode == 202)

        // 6. tools/list -> 200 で拡張4ツールを含む
        var listReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        listReq.httpMethod = "POST"
        listReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        listReq.setValue(mcpSessionID, forHTTPHeaderField: "Mcp-Session-Id")
        listReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        listReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.utf8)
        let (listData, listHttpResp) = try await session.data(for: listReq)
        #expect((listHttpResp as? HTTPURLResponse)?.statusCode == 200)
        let listJSON = try JSONValue.parse(data: listData)
        let listedNames = Set((listJSON["result"]?["tools"]?.arrayValue ?? []).compactMap { $0["name"]?.stringValue })
        #expect(listedNames.contains("cua_sky_topology"))
        #expect(listedNames.contains("check_permissions"))

        // 7. DELETE /mcp -> 204
        var delReq = URLRequest(url: baseURL.appendingPathComponent("mcp"))
        delReq.httpMethod = "DELETE"
        delReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        delReq.setValue(mcpSessionID, forHTTPHeaderField: "Mcp-Session-Id")
        let (_, delHttpResp) = try await session.data(for: delReq)
        #expect((delHttpResp as? HTTPURLResponse)?.statusCode == 204)

        await server.stop()
    }

    @Test("24本のアイドルTCP接続が張られていてもhealthzがタイムアウトせず応答する")
    func idleTCPConnectionsDoNotStarveHTTPServer() async throws {
        let scriptURL = try Self.makeMockUpstreamScript()
        defer { try? FileManager.default.removeItem(at: scriptURL.deletingLastPathComponent()) }

        let token = "test_token_value_1234567890_ABCDEFGHIJ"
        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path]
        )
        try server.start()
        let port = server.boundPort

        // 28本のソケットを接続して1バイトも送らず保持する
        var sockets: [Int32] = []
        for _ in 0..<28 {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc == 0 {
                sockets.append(fd)
            } else {
                Darwin.close(fd)
            }
        }
        defer {
            for fd in sockets { Darwin.close(fd) }
        }
        #expect(sockets.count == 28)

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2.0
        let session = URLSession(configuration: cfg)
        let (_, resp) = try await session.data(from: URL(string: "http://127.0.0.1:\(port)/healthz")!)
        #expect((resp as? HTTPURLResponse)?.statusCode == 200)

        await server.stop()
    }

    @Test("不正なdisplay_id(-1)でもクラッシュせずエラー応答になり、フォールバック画像もJPEGと座標メタデータを返す")
    func displayCaptureSafetyAndFallbackConversion() async throws {
        // 16x16 の PNG 画像を返すモック上流
        actor MockCaptureUpstream: UpstreamCaller {
            let pngBase64: String
            init() {
                let cs = CGColorSpaceCreateDeviceRGB()
                let ctx = CGContext(
                    data: nil, width: 16, height: 16, bitsPerComponent: 8,
                    bytesPerRow: 0, space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
                )!
                ctx.setFillColor(red: 0.2, green: 0.5, blue: 0.8, alpha: 1.0)
                ctx.fill(CGRect(x: 0, y: 0, width: 16, height: 16))
                let img = ctx.makeImage()!
                let mdata = NSMutableData()
                let dest = CGImageDestinationCreateWithData(mdata, UTType.png.identifier as CFString, 1, nil)!
                CGImageDestinationAddImage(dest, img, nil)
                CGImageDestinationFinalize(dest)
                self.pngBase64 = (mdata as Data).base64EncodedString()
            }

            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                if name == "agent_display" {
                    return JSONRPC.toolResult(text: "0", structuredContent: .object(["displays": .array([])]))
                }
                if name == "get_desktop_state" {
                    return JSONRPC.toolResult(
                        text: "ok",
                        extraContent: [.object(["type": .string("image"), "data": .string(pngBase64), "mimeType": .string("image/png")])]
                    )
                }
                return JSONRPC.toolResult(text: "ok")
            }
        }

        let mock = MockCaptureUpstream()

        // 負数の display_id でもトラップせず invalid_arguments エラーになること
        let badResp = await DisplayCaptureService.execute(
            arguments: .object(["display_id": .int(-1)]),
            upstream: mock
        )
        #expect(badResp["isError"]?.boolValue == true)
        #expect(badResp["structuredContent"]?["code"]?.stringValue == "invalid_arguments")

        // メインディスプレイキャプチャで JPEG 指定＋メタデータ返却を確認（権限あり/なし両方で保証される）
        let okResp = await DisplayCaptureService.execute(
            arguments: .object(["display_id": .string("primary"), "format": .string("jpeg"), "quality": .int(75)]),
            upstream: mock
        )
        #expect(okResp["isError"]?.boolValue != true)
        #expect(okResp["structuredContent"]?["format"]?.stringValue == "jpeg")
        #expect(okResp["structuredContent"]?["points_per_pixel_x"]?.doubleValue != nil)
        let imgBlock = okResp["content"]?.arrayValue?.first(where: { $0["type"]?.stringValue == "image" })
        #expect(imgBlock?["mimeType"]?.stringValue == "image/jpeg")
        if let b64 = imgBlock?["data"]?.stringValue, let raw = Data(base64Encoded: b64) {
            // JPEG SOI マジックバイト 0xFF 0xD8
            #expect(raw.count > 2 && raw[0] == 0xFF && raw[1] == 0xD8)
        }
    }

    @Test("WorkspaceSessionServiceのセッション間同期・PID所有者照合・再起動失効が正しく動作する")
    func workspaceCrossSessionSyncOwnershipAndBootExpiration() async throws {
        actor MockWorkspaceUpstream: UpstreamCaller {
            var currentX: Double = 100
            var currentY: Double = 120
            var currentW: Double = 900
            var currentH: Double = 700
            var activePID: Int = 4242
            var movedFrames: [(pid: Int, x: Double, y: Double)] = []

            func setOwner(pid: Int) { activePID = pid }

            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                switch name {
                case "set_config":
                    return JSONRPC.toolResult(text: "ok")
                case "agent_display":
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "displays": .array([
                                .object(["display_id": .int(99), "x": .double(2000), "y": .double(0), "width": .double(1920), "height": .double(1080)])
                            ])
                        ])
                    )
                case "list_windows":
                    let reqPID = arguments["pid"]?.intValue ?? 0
                    guard reqPID == activePID else {
                        return JSONRPC.toolResult(text: "0", structuredContent: .object(["windows": .array([])]))
                    }
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "windows": .array([
                                .object([
                                    "window_id": .int(555),
                                    "pid": .int(Int64(activePID)),
                                    "bounds": .object(["x": .double(currentX), "y": .double(currentY), "width": .double(currentW), "height": .double(currentH)])
                                ])
                            ])
                        ])
                    )
                case "set_window_frame":
                    let pid = arguments["pid"]?.intValue ?? 0
                    let x = arguments["x"]?.doubleValue ?? 0
                    let y = arguments["y"]?.doubleValue ?? 0
                    currentX = x
                    currentY = y
                    movedFrames.append((pid: pid, x: x, y: y))
                    return JSONRPC.toolResult(text: "moved")
                default:
                    return JSONRPC.toolResult(text: "ok")
                }
            }
        }

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-ws-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let stateFile = dir.appendingPathComponent("staged.json")

        let upstream = MockWorkspaceUpstream()
        let sessionA = WorkspaceSessionService(stateFileURL: stateFile, currentBootTimeSec: 1000)
        let sessionB = WorkspaceSessionService(stateFileURL: stateFile, currentBootTimeSec: 1000)
        let afterReboot = WorkspaceSessionService(stateFileURL: stateFile, currentBootTimeSec: 2000)

        // 1. セッション A で退避
        let stageResp = await sessionA.execute(
            arguments: .object(["action": .string("stage_window"), "pid": .int(4242), "window_id": .int(555)]),
            upstream: upstream
        )
        #expect(stageResp["isError"]?.boolValue != true)
        #expect(await upstream.currentX == 2040)

        // 2. 別PID での復元は拒否され、状態も壊されない
        await upstream.setOwner(pid: 9999)
        let mismatchResp = await sessionB.execute(
            arguments: .object(["action": .string("restore_window"), "pid": .int(9999), "window_id": .int(555)]),
            upstream: upstream
        )
        #expect(mismatchResp["isError"]?.boolValue == true)
        #expect(mismatchResp["structuredContent"]?["code"]?.stringValue == "window_owner_mismatch")

        // 3. 正しい PID なら別セッション B からも確実に元座標へ復元できる
        await upstream.setOwner(pid: 4242)
        let restoreResp = await sessionB.execute(
            arguments: .object(["action": .string("restore_window"), "pid": .int(4242), "window_id": .int(555)]),
            upstream: upstream
        )
        #expect(restoreResp["isError"]?.boolValue != true)
        #expect(restoreResp["structuredContent"]?["already_restored"]?.boolValue == false)
        #expect(await upstream.currentX == 100)
        #expect(await upstream.currentY == 120)

        // 4. 再退避後、OS再起動（bootTimeSec 変化）時は古い記録が失効する
        _ = await sessionA.execute(
            arguments: .object(["action": .string("stage_window"), "pid": .int(4242), "window_id": .int(555)]),
            upstream: upstream
        )
        let rebootResp = await afterReboot.execute(
            arguments: .object(["action": .string("restore_window"), "pid": .int(4242), "window_id": .int(555)]),
            upstream: upstream
        )
        #expect(rebootResp["structuredContent"]?["already_restored"]?.boolValue == true)
    }

    @Test("状態保存に失敗した場合はウィンドウ移動を行わず、16インスタンス並行更新でも全件復元できる")
    func workspacePersistFailureAbortsAndConcurrentInstancesPreserveAll() async throws {
        actor MockPerWindowUpstream: UpstreamCaller {
            let wid: Int
            let pid: Int
            var currentX: Double = 100
            var moved = false

            init(wid: Int, pid: Int) {
                self.wid = wid
                self.pid = pid
            }

            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                switch name {
                case "set_config":
                    return JSONRPC.toolResult(text: "ok")
                case "agent_display":
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "displays": .array([
                                .object(["display_id": .int(99), "x": .double(2000), "y": .double(0), "width": .double(1920), "height": .double(1080)])
                            ])
                        ])
                    )
                case "list_windows":
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "windows": .array([
                                .object([
                                    "window_id": .int(Int64(wid)),
                                    "pid": .int(Int64(pid)),
                                    "bounds": .object(["x": .double(currentX), "y": .double(120), "width": .double(800), "height": .double(600)])
                                ])
                            ])
                        ])
                    )
                case "set_window_frame":
                    currentX = arguments["x"]?.doubleValue ?? currentX
                    moved = true
                    return JSONRPC.toolResult(text: "moved")
                default:
                    return JSONRPC.toolResult(text: "ok")
                }
            }
        }

        // 1. 保存失敗（親パスが通常ファイルでディレクトリ作成不能）なら移動せずエラー返却
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-ws-conc-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let blockingFile = dir.appendingPathComponent("not-a-dir")
        try Data("x".utf8).write(to: blockingFile)
        let badStatePath = blockingFile.appendingPathComponent("staged.json")
        let badService = WorkspaceSessionService(stateFileURL: badStatePath, currentBootTimeSec: 1000)
        let badMock = MockPerWindowUpstream(wid: 777, pid: 777)

        let failResp = await badService.execute(
            arguments: .object(["action": .string("stage_window"), "pid": .int(777), "window_id": .int(777)]),
            upstream: badMock
        )
        #expect(failResp["isError"]?.boolValue == true)
        #expect(failResp["structuredContent"]?["code"]?.stringValue == "stage_state_persist_failed")
        #expect(await badMock.moved == false)

        // 2. 同一状態ファイルを共有する16個の独立インスタンスを並行実行しても16件すべて復元できる
        let sharedState = dir.appendingPathComponent("shared-staged.json")
        let services = (0..<16).map { _ in WorkspaceSessionService(stateFileURL: sharedState, currentBootTimeSec: 1000) }
        let mocks = (0..<16).map { i in MockPerWindowUpstream(wid: 100 + i, pid: 1000 + i) }

        await withTaskGroup(of: Void.self) { group in
            for i in 0..<16 {
                group.addTask {
                    _ = await services[i].execute(
                        arguments: .object(["action": .string("stage_window"), "pid": .int(Int64(1000 + i)), "window_id": .int(Int64(100 + i))]),
                        upstream: mocks[i]
                    )
                }
            }
        }

        var restoredCount = 0
        for i in 0..<16 {
            _ = await services[i].execute(
                arguments: .object(["action": .string("restore_window"), "pid": .int(Int64(1000 + i)), "window_id": .int(Int64(100 + i))]),
                upstream: mocks[i]
            )
            if await mocks[i].currentX == 100 {
                restoredCount += 1
            }
        }
        #expect(restoredCount == 16)

        // 3. 同一ウィンドウへの並行 stage_window で一方が失敗しても他方の復元記録は失われない
        actor FlakyThenSuccessUpstream: UpstreamCaller {
            var currentX: Double = 100
            var currentY: Double = 120
            var callIndex = 0

            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                switch name {
                case "set_config":
                    return JSONRPC.toolResult(text: "ok")
                case "agent_display":
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "displays": .array([
                                .object(["display_id": .int(99), "x": .double(2000), "y": .double(0), "width": .double(1920), "height": .double(1080)])
                            ])
                        ])
                    )
                case "list_windows":
                    return JSONRPC.toolResult(
                        text: "1",
                        structuredContent: .object([
                            "windows": .array([
                                .object([
                                    "window_id": .int(555),
                                    "pid": .int(4242),
                                    "bounds": .object(["x": .double(currentX), "y": .double(currentY), "width": .double(800), "height": .double(600)])
                                ])
                            ])
                        ])
                    )
                case "set_window_frame":
                    callIndex += 1
                    if callIndex == 1 {
                        try? await Task.sleep(for: .milliseconds(50))
                        return JSONRPC.toolResult(text: "transient failure", isError: true)
                    }
                    currentX = arguments["x"]?.doubleValue ?? currentX
                    currentY = arguments["y"]?.doubleValue ?? currentY
                    return JSONRPC.toolResult(text: "moved")
                default:
                    return JSONRPC.toolResult(text: "ok")
                }
            }
        }

        let raceState = dir.appendingPathComponent("race-staged.json")
        let svcA = WorkspaceSessionService(stateFileURL: raceState, currentBootTimeSec: 1000)
        let svcB = WorkspaceSessionService(stateFileURL: raceState, currentBootTimeSec: 1000)
        let raceMock = FlakyThenSuccessUpstream()

        async let resA = svcA.execute(arguments: .object(["action": .string("stage_window"), "pid": .int(4242), "window_id": .int(555)]), upstream: raceMock)
        try? await Task.sleep(for: .milliseconds(10))
        async let resB = svcB.execute(arguments: .object(["action": .string("stage_window"), "pid": .int(4242), "window_id": .int(555)]), upstream: raceMock)
        let (rA, rB) = await (resA, resB)
        #expect(rA["isError"]?.boolValue == true)
        #expect(rB["isError"]?.boolValue != true)
        #expect(await raceMock.currentX == 2040)

        let raceRestore = await svcB.execute(
            arguments: .object(["action": .string("restore_window"), "pid": .int(4242), "window_id": .int(555)]),
            upstream: raceMock
        )
        #expect(raceRestore["structuredContent"]?["already_restored"]?.boolValue == false)
        #expect(await raceMock.currentX == 100)
    }

    @Test("BridgeDiagnosticsがHTTPヘルスチェックとJSON出力を正しく生成する")
    func diagnosticsCollectsHTTPHealthAndJSON() async throws {
        let scriptURL = try Self.makeMockUpstreamScript()
        defer { try? FileManager.default.removeItem(at: scriptURL.deletingLastPathComponent()) }

        let token = "test_token_value_1234567890_ABCDEFGHIJ"
        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path]
        )
        try server.start()
        let port = server.boundPort

        let snap = await BridgeDiagnostics.collect(
            cuaBin: "/usr/bin/python3",
            httpHost: "127.0.0.1",
            httpPort: port,
            cachedCuaVersion: "mock 0.73.3"
        )
        #expect(snap.cuaExecutable == true)
        #expect(snap.cuaVersion == "mock 0.73.3")
        #expect(snap.httpHealthy == true)
        #expect(snap.httpPort == port)
        let json = snap.toJSON()
        #expect(json["http_bridge"]?["healthy"]?.boolValue == true)
        #expect(json["http_bridge"]?["host"]?.stringValue == "127.0.0.1")
        #expect(json["bridge_permissions"]?["accessibility"]?.boolValue != nil)

        // ワイルドカード待受指定でもヘルスチェック先が 127.0.0.1 / [::1] へ正規化され接続できること
        #expect(BridgeDiagnostics.normalizedProbeHost("0.0.0.0") == "127.0.0.1")
        #expect(BridgeDiagnostics.normalizedProbeHost("::") == "[::1]")
        #expect(await BridgeDiagnostics.probeHTTPHealth(host: "0.0.0.0", port: port) == true)

        await server.stop()
    }
}
