import Darwin
import Foundation
import Testing
@testable import CuaSkyBridgeCore

@Suite("ClientActivityRegistry クライアント可視化テスト")
struct ClientActivityRegistryTests {
    private func makeTempDir() throws -> URL {
        let raw = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-clients-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
        return raw
    }

    private func makeMockUpstreamScript(in dir: URL) throws -> URL {
        let scriptURL = dir.appendingPathComponent("mock_cua.py")
        let script = """
        import json, sys, time

        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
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
                        "instructions": "base"
                    }
                }
            elif method == "tools/call":
                tname = msg.get("params", {}).get("name")
                if tname == "slow_tool":
                    time.sleep(0.8)
                resp = {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {"content": [{"type": "text", "text": "ok"}]}
                }
            else:
                resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
            sys.stdout.write(json.dumps(resp) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)
        return scriptURL
    }

    @Test("登録・clientInfo更新・ツール開始終了・ソート順・解除が正しく動作する")
    func lifecycleAndSorting() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let registry = ClientActivityRegistry(
            stateFileURL: dir.appendingPathComponent("clients.json"),
            currentBootTimeSec: 1_700_000_000
        )

        let baseTime = Date(timeIntervalSince1970: 1_700_001_000)
        registry.register(
            sessionID: "stdio-1",
            transport: "stdio",
            ownerPID: getpid(),
            parentProcessName: "antigravity",
            clientName: "antigravity",
            now: baseTime
        )
        registry.register(
            sessionID: "http-1",
            transport: "http",
            ownerPID: getpid(),
            clientName: "http-client",
            userAgent: "Gemini-Spark/1.0\nEvilControl",
            remoteAddress: "203.0.113.10",
            now: baseTime.addingTimeInterval(5)
        )
        registry.updateClientInfo(
            sessionID: "http-1",
            clientName: "gemini-spark",
            clientVersion: "2.0",
            now: baseTime.addingTimeInterval(6)
        )

        // stdio-1 でツール実行開始 -> activeToolName がある方が先頭になる
        registry.recordToolStart(
            sessionID: "stdio-1",
            toolName: "cua_sky_topology",
            now: baseTime.addingTimeInterval(7)
        )
        var active = registry.listActiveClients(now: baseTime.addingTimeInterval(8))
        #expect(active.count == 2)
        #expect(active[0].id == "stdio-1")
        #expect(active[0].activeToolName == "cua_sky_topology")
        #expect(active[1].id == "http-1")
        #expect(active[1].clientName == "gemini-spark")
        #expect(active[1].userAgent == "Gemini-Spark/1.0 EvilControl")

        // 実行終了 -> lastActivityAt の新しい方が先頭
        registry.recordToolFinish(
            sessionID: "stdio-1",
            toolName: "cua_sky_topology",
            now: baseTime.addingTimeInterval(10)
        )
        active = registry.listActiveClients(now: baseTime.addingTimeInterval(11))
        #expect(active[0].id == "stdio-1")
        #expect(active[0].activeToolName == nil)
        #expect(active[0].lastToolName == "cua_sky_topology")
        #expect(active[0].requestCount == 1)

        registry.unregister(sessionID: "http-1", now: baseTime.addingTimeInterval(12))
        #expect(registry.listActiveClients(now: baseTime.addingTimeInterval(12)).count == 1)
    }

    @Test("死亡PID・再起動前レコード・期限切れHTTPセッションを自動除外する")
    func prunesDeadAndStaleEntries() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let fileURL = dir.appendingPathComponent("clients.json")
        let bootSec: Int64 = 1_700_000_000
        let now = Date(timeIntervalSince1970: 1_700_002_000)

        let oldBootRegistry = ClientActivityRegistry(stateFileURL: fileURL, currentBootTimeSec: bootSec - 10)
        oldBootRegistry.register(sessionID: "old-boot", transport: "stdio", ownerPID: getpid(), clientName: "old", now: now)

        let registry = ClientActivityRegistry(stateFileURL: fileURL, currentBootTimeSec: bootSec)
        registry.register(sessionID: "dead-pid", transport: "stdio", ownerPID: 999_991, clientName: "dead", now: now)
        registry.register(sessionID: "expired-http", transport: "http", ownerPID: getpid(), clientName: "stale", now: now.addingTimeInterval(-600))
        registry.register(sessionID: "live-stdio", transport: "stdio", ownerPID: getpid(), clientName: "live", now: now.addingTimeInterval(-600))

        let active = registry.listActiveClients(now: now, httpIdleTimeout: 300)
        #expect(active.map(\.id) == ["live-stdio"])
    }

    @Test("HTTPBridgeServerが接続クライアント・ツール履歴・DELETE削除・アイドルTTL回収を記録する")
    func httpBridgeTracksAndCleansClients() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("active_clients.json"))
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            maxSessions: 8,
            idleTTL: 0.25
        )
        try server.start()
        let port = server.boundPort
        let baseURL = URL(string: "http://127.0.0.1:\(port)/mcp")!

        let cfg = URLSessionConfiguration.ephemeral
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }

        // 1. initialize (User-Agent + CF-Connecting-IP + clientInfo)
        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.setValue("GeminiSparkTest/1.0", forHTTPHeaderField: "User-Agent")
        initReq.setValue("198.51.100.42", forHTTPHeaderField: "CF-Connecting-IP")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"gemini-spark","version":"1.2"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let httpResp = initResp as! HTTPURLResponse
        #expect(httpResp.statusCode == 200)
        let sid = httpResp.value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sid.isEmpty)

        // 2. tools/call -> 履歴が記録される
        var callReq = URLRequest(url: baseURL)
        callReq.httpMethod = "POST"
        callReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        callReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        callReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        callReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_windows","arguments":{}}}"#.utf8)
        let (_, callResp) = try await session.data(for: callReq)
        #expect((callResp as! HTTPURLResponse).statusCode == 200)

        var recorded = registry.listActiveClients()
        #expect(recorded.count == 1)
        #expect(recorded[0].clientName == "gemini-spark")
        #expect(recorded[0].clientVersion == "1.2")
        #expect(recorded[0].remoteAddress == "198.51.100.42")
        #expect(recorded[0].lastToolName == "list_windows")
        #expect(recorded[0].activeToolName == nil)
        #expect(recorded[0].requestCount == 2)

        // 3. DELETE /mcp で即座に登録解除される
        var delReq = URLRequest(url: baseURL)
        delReq.httpMethod = "DELETE"
        delReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        delReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        let (_, delResp) = try await session.data(for: delReq)
        #expect((delResp as! HTTPURLResponse).statusCode == 204)
        #expect(registry.listActiveClients().isEmpty)

        // 4. DELETE せずに idleTTL 超過後、新セッション作成時の pruneExpired で回収されること
        let (_, init2Resp) = try await session.data(for: initReq)
        let sid2 = (init2Resp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(registry.listActiveClients().count == 1)
        try await Task.sleep(for: .milliseconds(350))
        let (_, init3Resp) = try await session.data(for: initReq)
        let sid3 = (init3Resp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        recorded = registry.listActiveClients()
        #expect(recorded.count == 1)
        #expect(recorded[0].id == "http-\(sid3)")
        #expect(recorded[0].id != "http-\(sid2)")

        await server.stop()
        #expect(registry.listActiveClients().isEmpty)
    }

    @Test("並行ツール呼び出しでは最後の呼び出しが完了するまで実行中状態を維持する")
    func concurrentToolCallsMaintainActiveState() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let registry = ClientActivityRegistry(
            stateFileURL: dir.appendingPathComponent("clients.json"),
            currentBootTimeSec: 1_700_000_000
        )
        let t0 = Date(timeIntervalSince1970: 1_700_001_000)
        registry.register(sessionID: "http-c", transport: "http", ownerPID: getpid(), clientName: "parallel", now: t0)

        registry.recordToolStart(sessionID: "http-c", toolName: "slow_tool", callID: "c1", now: t0.addingTimeInterval(1))
        registry.recordToolStart(sessionID: "http-c", toolName: "fast_tool", callID: "c2", now: t0.addingTimeInterval(2))

        // c2 が先に終わっても c1 が残っている間は実行中状態のまま
        registry.recordToolFinish(sessionID: "http-c", toolName: "fast_tool", callID: "c2", now: t0.addingTimeInterval(3))
        var active = registry.listActiveClients(now: t0.addingTimeInterval(4))
        #expect(active.count == 1)
        #expect(active[0].activeToolName == "slow_tool")
        #expect(active[0].activeCalls.count == 1)

        // 最後の c1 が終わって初めて待機状態に戻る
        registry.recordToolFinish(sessionID: "http-c", toolName: "slow_tool", callID: "c1", now: t0.addingTimeInterval(5))
        active = registry.listActiveClients(now: t0.addingTimeInterval(6))
        #expect(active.count == 1)
        #expect(active[0].activeToolName == nil)
        #expect(active[0].activeCalls.isEmpty)
        #expect(active[0].lastToolName == "slow_tool")
    }

    @Test("実行中リクエストはidleTTL定期回収から保護され、同プロセス他サーバー停止でも記録が消えない")
    func inFlightProtectedFromPrunerAndSiblingStop() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("active_clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let serverA = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit,
            idleTTL: 0.35,
            pruneInterval: 0.05
        )
        let serverB = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit,
            idleTTL: 10.0,
            pruneInterval: 5.0
        )
        try serverA.start()
        try serverB.start()

        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        let urlA = URL(string: "http://127.0.0.1:\(serverA.boundPort)/mcp")!
        let urlB = URL(string: "http://127.0.0.1:\(serverB.boundPort)/mcp")!

        func makeReq(_ url: URL, sid: String? = nil, body: String) -> URLRequest {
            var r = URLRequest(url: url)
            r.httpMethod = "POST"
            r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let sid { r.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id") }
            r.httpBody = Data(body.utf8)
            return r
        }

        // B にセッション作成
        let (_, respB) = try await session.data(for: makeReq(urlB, body: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"client-b"}}}"#))
        let sidB = (respB as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sidB.isEmpty)

        // A にセッション作成し、idleTTL(0.35s) を超える slow_tool(0.8s) を実行
        let (_, respA) = try await session.data(for: makeReq(urlA, body: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"client-a"}}}"#))
        let sidA = (respA as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        let (slowData, slowResp) = try await session.data(for: makeReq(urlA, sid: sidA, body: #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}"#))
        #expect((slowResp as! HTTPURLResponse).statusCode == 200)
        let slowJSON = try JSONValue.parse(data: slowData)
        #expect(slowJSON["error"] == nil)

        // 完了後 0.55s 待てば定期回収で A のセッションだけ掃除される（B は残る）
        try await Task.sleep(for: .milliseconds(550))
        var clients = registry.listActiveClients()
        #expect(clients.map(\.clientName) == ["client-b"])

        // A を停止しても B のクライアント記録は消えないこと
        await serverA.stop()
        clients = registry.listActiveClients()
        #expect(clients.map(\.clientName) == ["client-b"])

        await serverB.stop()
        #expect(registry.listActiveClients().isEmpty)
    }

    @Test("全セッション実行中で上限到達時は503で拒否し既存実行中セッションを守る")
    func enforcesMaxSessionsWhileInFlight() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("cap_clients.json"))
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            maxSessions: 1,
            idleTTL: 10.0,
            pruneInterval: 5.0
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        func makeReq(sid: String? = nil, body: String) -> URLRequest {
            var r = URLRequest(url: baseURL)
            r.httpMethod = "POST"
            r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let sid { r.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id") }
            r.httpBody = Data(body.utf8)
            return r
        }

        let (_, initResp) = try await session.data(for: makeReq(body: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"primary"}}}"#))
        let sid1 = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sid1.isEmpty)

        // 1つ目のセッションで slow_tool(0.35s) を非同期実行中に、2つ目のセッション作成が 503 になる
        async let slowCall = session.data(for: makeReq(sid: sid1, body: #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}"#))
        try await Task.sleep(for: .milliseconds(80))

        let (_, overflowResp) = try await session.data(for: makeReq(body: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"overflow"}}}"#))
        #expect((overflowResp as! HTTPURLResponse).statusCode == 503)
        #expect(registry.listActiveClients().count == 1)

        // 実行中だった 1つ目は影響を受けず 200 OK で完了し、その後なら 2つ目もアイドル退避して作成できる
        let (_, slowHTTP) = try await slowCall
        #expect((slowHTTP as! HTTPURLResponse).statusCode == 200)

        let (_, recoveredResp) = try await session.data(for: makeReq(body: #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"second"}}}"#))
        #expect((recoveredResp as! HTTPURLResponse).statusCode == 200)

        await server.stop()
    }

    @Test("セッション固有のidleTimeoutSecは360秒を超える場合も既定監視やツール更新で失われない")
    func respectsPerSessionIdleTimeout() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("ttl_clients.json"))
        let past = Date().addingTimeInterval(-370)

        registry.register(
            sessionID: "http-live-600s",
            transport: "http",
            ownerPID: getpid(),
            clientName: "long-ttl-client",
            idleTimeoutSec: 600,
            now: past
        )

        // 引数なし listActiveClients() でも削除されず、ツール開始・更新もそのまま反映される
        #expect(registry.listActiveClients().count == 1)
        registry.recordToolStart(sessionID: "http-live-600s", toolName: "cua_sky_topology", callID: "call-1")
        let updated = registry.listActiveClients()
        #expect(updated.count == 1)
        #expect(updated[0].activeToolName == "cua_sky_topology")
        #expect(updated[0].requestCount == 1)
    }

    @Test("cua-driver status 出力と ps 引数から --grant existing-profile 付与状態を判定できる")
    func detectsExistingProfileGrant() {
        let sampleStatus = """
        Cua Driver daemon is running
          socket: /tmp/cua-driver.sock
          pid: 27577
          tool calls: open
        """
        #expect(BridgeDiagnostics.parseDaemonPID(fromStatusOutput: sampleStatus) == 27577)
        #expect(BridgeDiagnostics.commandLineGrantsExistingProfile("/Applications/CuaDriver.app/Contents/MacOS/cua-driver serve --grant existing-profile") == true)
        #expect(BridgeDiagnostics.commandLineGrantsExistingProfile("/Applications/CuaDriver.app/Contents/MacOS/cua-driver serve --grant=existing-profile") == true)
        #expect(BridgeDiagnostics.commandLineGrantsExistingProfile("/Applications/CuaDriver.app/Contents/MacOS/cua-driver serve --dangerously-bypass-approvals") == true)
        #expect(BridgeDiagnostics.commandLineGrantsExistingProfile("/Applications/CuaDriver.app/Contents/MacOS/cua-driver serve") == false)
    }

    @Test("転送ヘッダーが無い直接接続ではacceptした接続元IPを記録する")
    func recordsSocketPeerAddressWhenNoForwardHeaders() {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        inet_pton(AF_INET, "192.0.2.55", &sin.sin_addr)

        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { dst in
            withUnsafeBytes(of: sin) { src in
                dst.copyMemory(from: src)
            }
        }

        let formatted = HTTPBridgeServer.formatSocketAddress(&storage)
        #expect(formatted == "192.0.2.55")
        #expect(HTTPBridgeServer.extractRemoteAddress(from: [], peerAddress: formatted) == "192.0.2.55")
        // 非ループバック直接接続ではクライアントの X-Forwarded-For で偽装できないこと
        #expect(HTTPBridgeServer.extractRemoteAddress(
            from: [("X-Forwarded-For", "198.51.100.1")],
            peerAddress: formatted
        ) == "192.0.2.55")
        // ループバックプロキシ経由なら CF-Connecting-IP を採用すること
        #expect(HTTPBridgeServer.extractRemoteAddress(
            from: [("CF-Connecting-IP", "203.0.113.7")],
            peerAddress: "127.0.0.1"
        ) == "203.0.113.7")
    }
}
