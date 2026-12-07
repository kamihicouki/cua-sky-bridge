import Foundation
import Testing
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
}
