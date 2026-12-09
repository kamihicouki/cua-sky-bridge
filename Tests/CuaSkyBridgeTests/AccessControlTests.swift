import Darwin
import Foundation
import Testing
@testable import CuaSkyBridgeCore

@Suite("AccessControl & AuditLog 結合テスト", .serialized)
struct AccessControlTests {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-acl-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeMockUpstreamScript(in dir: URL) throws -> URL {
        let scriptURL = dir.appendingPathComponent("mock_acl_cua.py")
        let script = """
        import json, sys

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
                if tname == "list_windows":
                    res = {"content": [{"type": "text", "text": "[]"}], "structuredContent": {"windows": []}}
                else:
                    res = {"content": [{"type": "text", "text": "clicked"}]}
                resp = {"jsonrpc": "2.0", "id": mid, "result": res}
            else:
                resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
            sys.stdout.write(json.dumps(resp) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)
        return scriptURL
    }

    @Test("AccessControlServiceのキー生成・読み取り専用判定・0600権限・承認制自動許可が正しい")
    func serviceBasicsAndWhitelist() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let policyURL = dir.appendingPathComponent("access_policy.json")
        let service = AccessControlService(policyFileURL: policyURL)

        // OS から検証可能な stdio 親プロセスキー生成（自己申告名では作らない）
        #expect(AccessControlService.makeVerifiedStdioClientKey(parentProcessName: "Language Server", parentPID: 4242) == "stdio:language_server")
        #expect(AccessControlService.makeVerifiedStdioClientKey(parentProcessName: "stdio-client", parentPID: 4242) == "stdio:pid-4242")
        #expect(AccessControlService.makeVerifiedStdioClientKey(parentProcessName: nil, parentPID: 99) == "stdio:pid-99")
        #expect(AccessControlService.sharedHTTPTokenClientKey == "http:shared-token")

        // 読み取り専用ホワイトリスト検証（空白のみの出力パスも拒否）
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_topology", arguments: .object([:])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "list_windows", arguments: .object([:])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_offspace_ax", arguments: .object(["action": .string("inspect")])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_offspace_ax", arguments: .object(["action": .string("perform")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_workspace", arguments: .object(["action": .string("status")])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_workspace", arguments: .object(["action": .string("stage_window")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "click", arguments: .object([:])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["out_file": .string(" ")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "get_window_state", arguments: .object(["screenshot_out_file": .string(" ")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "check_permissions", arguments: .object([:])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "check_permissions", arguments: .object(["prompt": .bool(false)])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "check_permissions", arguments: .object(["prompt": .bool(true)])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "check_permissions", arguments: .object(["prompt": .string("true")])) == false)

        // 承認制へ切り替えると現在接続中クライアントが自動で allow になり、ファイル権限が 0600 になる
        let existing = ClientConnectionInfo(
            id: "http-1",
            transport: "http",
            ownerPID: getpid(),
            clientName: "existing-agent",
            connectedAt: Date(),
            lastActivityAt: Date(),
            bootTimeSec: 1
        )
        let updated = try service.setAccessMode(.approvalRequired, autoAllowClients: [existing])
        #expect(updated.accessMode == .approvalRequired)
        #expect(existing.clientKey == AccessControlService.sharedHTTPTokenClientKey)
        #expect(updated.rules[AccessControlService.sharedHTTPTokenClientKey]?.decision == .allow)

        var st = stat()
        #expect(lstat(policyURL.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)
    }

    @Test("AuditLogStoreの追記・上限ローテーション・クリアが正しく動作する")
    func auditLogRotationAndClear() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let logURL = dir.appendingPathComponent("audit_log.jsonl")
        let store = AuditLogStore(logFileURL: logURL, maxEntries: 3)

        for i in 1...5 {
            store.append(AuditLogEntry(
                sessionID: "s\(i)",
                transport: "http",
                clientKey: "http:test",
                clientName: "test",
                toolName: "tool_\(i)",
                durationMs: i * 10,
                outcome: "ok"
            ))
        }

        let recent = store.recentEntries(limit: 10)
        #expect(recent.map(\.toolName) == ["tool_5", "tool_4", "tool_3"])

        store.clear()
        #expect(store.recentEntries().isEmpty)
    }

    @Test("HTTPBridgeServerで承認制・強制切断・一時停止・読み取り専用・ブロックと監査ログが連動する")
    func httpAccessControlIntegration() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 50)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        _ = try access.setAccessMode(.approvalRequired)

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        func post(sid: String? = nil, body: String) async throws -> (Int, HTTPURLResponse, JSONValue) {
            var req = URLRequest(url: baseURL)
            req.httpMethod = "POST"
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            if let sid { req.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id") }
            req.httpBody = Data(body.utf8)
            let (data, resp) = try await session.data(for: req)
            let http = resp as! HTTPURLResponse
            let json = (try? JSONValue.parse(data: data)) ?? .null
            return (http.statusCode, http, json)
        }

        let initBody = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"spark-bot"}}}"#

        let sharedKey = AccessControlService.sharedHTTPTokenClientKey

        // 1. 承認制モードでは未承認の共有トークンクライアントは 403 + pending 登録
        let (s1, _, j1) = try await post(body: initBody)
        #expect(s1 == 403)
        #expect(j1["error"]?.stringValue == "client_approval_required")
        #expect(access.currentState().pendingRules.map(\.clientKey) == [sharedKey])

        // 2. 読み取り専用で許可 -> initialize は 200、list_windows は許可、click は拒否 + blocked 監査記録
        _ = try access.setClientRule(
            clientKey: sharedKey,
            transport: "http",
            displayName: "spark-bot",
            decision: .readOnly
        )
        let (s2, h2, _) = try await post(body: initBody)
        #expect(s2 == 200)
        let sid1 = h2.value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sid1.isEmpty)

        let (sList, _, jList) = try await post(sid: sid1, body: #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_windows","arguments":{}}}"#)
        #expect(sList == 200)
        #expect(jList["result"]?["isError"]?.boolValue != true)

        let (sClick, _, jClick) = try await post(sid: sid1, body: #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"click","arguments":{"x":10,"y":10}}}"#)
        #expect(sClick == 200)
        #expect(jClick["result"]?["isError"]?.boolValue == true)
        #expect(jClick["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")

        // 3. 通常許可 + 緊急停止(paused) -> 全ツール拒否
        _ = try access.setClientRule(clientKey: sharedKey, transport: "http", displayName: "spark-bot", decision: .allow)
        _ = try access.setGlobalExecutionMode(.paused)
        let (sPaused, _, jPaused) = try await post(sid: sid1, body: #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_windows","arguments":{}}}"#)
        #expect(sPaused == 200)
        #expect(jPaused["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")

        // 4. 再開後に click 成功 -> 監査ログ確認
        _ = try access.setGlobalExecutionMode(.normal)
        let (sClickOK, _, jClickOK) = try await post(sid: sid1, body: #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"click","arguments":{"x":10,"y":10}}}"#)
        #expect(sClickOK == 200)
        #expect(jClickOK["result"]?["isError"]?.boolValue != true)

        let logs = audit.recentEntries(limit: 10)
        #expect(logs.count == 4)
        #expect(logs[0].toolName == "click")
        #expect(logs[0].outcome == "ok")
        #expect(logs[1].outcome == "blocked")
        #expect(logs[1].detail == "bridge_paused")

        // 5. セッション強制切断 -> 即座に activeClients から消え、旧 SID は 404
        let disconnected = await server.disconnectSession(sid1)
        #expect(disconnected == true)
        #expect(registry.listActiveClients().isEmpty)
        let (sAfterDisc, _, _) = try await post(sid: sid1, body: #"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#)
        #expect(sAfterDisc == 404)

        // 6. 新規接続後、ブロック(deny) + disconnectClient -> 即切断 & 再 initialize も 403
        let (sReinit, hReinit, _) = try await post(body: initBody)
        #expect(sReinit == 200)
        let sid2 = hReinit.value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        _ = try access.setClientRule(clientKey: sharedKey, transport: "http", displayName: "spark-bot", decision: .deny)
        let kicked = await server.disconnectClient(clientKey: sharedKey)
        #expect(kicked == 1)
        let (sBlockedReinit, _, jBlocked) = try await post(body: initBody)
        #expect(sBlockedReinit == 403)
        #expect(jBlocked["error"]?.stringValue == "client_blocked")
        let (sOldSid2, _, _) = try await post(sid: sid2, body: #"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#)
        #expect(sOldSid2 == 404)

        await server.stop()
    }

    @Test("読み取り専用モードでファイル出力引数付きのスクリーンショットは拒否されポリシーファイルを書き換えられない")
    func readOnlyOutFileRejected() async throws {
        // 静的判定の網羅確認
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object([:])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["out_file": .string(""), "output_path": .null])) == true)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["out_file": .string(" ")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["out_file": .string("/tmp/shot.png")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["output_path": .string("/tmp/shot.png")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "cua_sky_capture_display", arguments: .object(["save_path": .string("/tmp/shot.png")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "get_window_state", arguments: .object(["screenshot_out_file": .string("/tmp/w.png")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "get_desktop_state", arguments: .object(["screenshot_out_file": .string("/tmp/d.png")])) == false)
        #expect(AccessControlService.isReadOnlyTool(name: "get_desktop_state", arguments: .object([:])) == true)

        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let policyURL = dir.appendingPathComponent("policy.json")
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: policyURL)
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        _ = try access.setGlobalExecutionMode(.readOnly)
        let originalPolicyData = try Data(contentsOf: policyURL)

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        defer {
            Task { await server.stop() }
        }
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"reader-bot"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let sid = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""

        var callReq = URLRequest(url: baseURL)
        callReq.httpMethod = "POST"
        callReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        callReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        callReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        let payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": [
                "name": "cua_sky_capture_display",
                "arguments": ["out_file": policyURL.path]
            ]
        ]
        callReq.httpBody = try JSONSerialization.data(withJSONObject: payload)
        let (callData, _) = try await session.data(for: callReq)
        let callJson = try JSONValue.parse(data: callData)

        #expect(callJson["result"]?["isError"]?.boolValue == true)
        #expect(callJson["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")
        #expect(try Data(contentsOf: policyURL) == originalPolicyData)

        await server.stop()
    }

    @Test("破損したポリシーファイルは fail-closed で拒否され保存失敗時はエラーを送出する")
    func corruptedPolicyFailClosedAndWriteError() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let brokenURL = dir.appendingPathComponent("broken_policy.json")
        try Data("{not valid json".utf8).write(to: brokenURL)

        let brokenService = AccessControlService(policyFileURL: brokenURL)
        let state = brokenService.currentState()
        #expect(state.accessMode == .approvalRequired)
        #expect(state.globalExecutionMode == .paused)

        let decision = brokenService.evaluateConnection(
            clientKey: "http:unknown",
            transport: "http",
            displayName: "unknown",
            remoteAddress: "127.0.0.1"
        )
        if case .denied(let code, _) = decision {
            #expect(code == "policy_corrupted")
        } else {
            Issue.record("Expected .denied(code: \"policy_corrupted\"), got \(decision)")
        }

        // ファイルパス上にディレクトリを作れない場所を指定して保存エラーを検証
        let blockerFile = dir.appendingPathComponent("not_a_directory")
        try Data("x".utf8).write(to: blockerFile)
        let unwritableURL = blockerFile.appendingPathComponent("policy.json")
        let unwritableService = AccessControlService(policyFileURL: unwritableURL)

        #expect(throws: AccessPolicyError.self) {
            _ = try unwritableService.setAccessMode(.approvalRequired)
        }
    }

    @Test("汎用的な clientInfo.name でも User-Agent 由来の clientKey を保持し HTTP 切断は stdio ID を拒否する")
    func httpGenericClientInfoPreservesUserAgentKeyAndRejectsStdioDisconnect() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var req = URLRequest(url: baseURL)
        req.httpMethod = "POST"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("GeminiSpark/2.0", forHTTPHeaderField: "User-Agent")
        req.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"http-client"}}}"#.utf8)

        let (_, resp) = try await session.data(for: req)
        #expect((resp as! HTTPURLResponse).statusCode == 200)

        let active = registry.listActiveClients()
        #expect(active.count == 1)
        #expect(active[0].clientKey == AccessControlService.sharedHTTPTokenClientKey)
        #expect(active[0].clientName == "GeminiSpark/2.0")

        let stdioRejected = await server.disconnectSession("stdio-999")
        #expect(stdioRejected == false)

        await server.stop()
    }

    @Test("StdioTransport はアイドル待機中でも切断要求で即座に終了する")
    func stdioIdlePipeDisconnect() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)

        var inPipe: [Int32] = [0, 0]
        var outPipe: [Int32] = [0, 0]
        #expect(Darwin.pipe(&inPipe) == 0)
        #expect(Darwin.pipe(&outPipe) == 0)
        let inRead = inPipe[0]
        let inWrite = inPipe[1]
        let outRead = outPipe[0]
        let outWrite = outPipe[1]

        let outHandle = FileHandle(fileDescriptor: outWrite, closeOnDealloc: true)
        defer {
            Darwin.close(inRead)
            Darwin.close(inWrite)
            Darwin.close(outRead)
        }

        let sid = "stdio-test-disconnect"
        let runTask = Task {
            await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [scriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inRead,
                outputHandle: outHandle,
                sessionIDOverride: sid
            )
        }

        // セッション登録されるまで待機
        var registered = false
        for _ in 0..<40 {
            if registry.listActiveClients().contains(where: { $0.id == sid }) {
                registered = true
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(registered == true)

        // stdin が開いたまま（EOFなし）でも切断要求で終了する
        try access.requestSessionDisconnect(sessionID: sid)
        let exitCode = await runTask.value
        #expect(exitCode == 0)
        #expect(registry.listActiveClients().contains(where: { $0.id == sid }) == false)
    }

    @Test("汎用名 updateClientInfo でも登録キーと認可キーが一致し、実行中上流待機でも切断で即終了する")
    func genericStdioKeyConsistencyAndActiveCallDisconnect() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))

        // 1. 親プロセス由来のキーに対して汎用 clientInfo ("stdio-client") が来ても clientKey が壊れないこと
        registry.register(
            sessionID: "stdio-123",
            transport: "stdio",
            ownerPID: getpid(),
            parentProcessName: "Codex Helper",
            clientKey: "stdio:codex_helper",
            clientName: "Codex Helper"
        )
        registry.updateClientInfo(sessionID: "stdio-123", clientName: "stdio-client", clientVersion: "1.0")
        let updated = registry.listActiveClients()
        #expect(updated.count == 1)
        #expect(updated[0].clientKey == "stdio:codex_helper")
        #expect(updated[0].clientName == "Codex Helper")

        _ = try access.setClientRule(
            clientKey: "stdio:codex_helper",
            transport: "stdio",
            displayName: "Codex Helper",
            decision: .readOnly
        )
        let check = access.evaluateToolCall(
            sessionID: "stdio-123",
            clientKey: updated[0].clientKey,
            toolName: "click",
            arguments: .object([:])
        )
        if case .denied(let code, _) = check {
            #expect(code == "bridge_read_only_mode")
        } else {
            Issue.record("Expected read-only denial for stdio:codex_helper")
        }
    }

    @Test("StdioTransport は上流ツール応答待ち中でも切断要求で即座に終了する")
    func stdioSlowUpstreamDisconnect() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let slowScriptURL = dir.appendingPathComponent("slow_mock_cua.py")
        let slowScript = """
        import json, sys, time
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            if msg.get("method") == "tools/call":
                time.sleep(10)
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}}) + "\\n")
            sys.stdout.flush()
        """
        try slowScript.write(to: slowScriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)

        var inPipe: [Int32] = [0, 0]
        var outPipe: [Int32] = [0, 0]
        #expect(Darwin.pipe(&inPipe) == 0)
        #expect(Darwin.pipe(&outPipe) == 0)
        let inRead = inPipe[0]
        let inWrite = inPipe[1]
        let outRead = outPipe[0]
        let outWrite = outPipe[1]
        let outHandle = FileHandle(fileDescriptor: outWrite, closeOnDealloc: true)
        defer {
            Darwin.close(inRead)
            Darwin.close(inWrite)
            Darwin.close(outRead)
        }

        let sid = "stdio-slow-disconnect"
        let runTask = Task {
            await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [slowScriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inRead,
                outputHandle: outHandle,
                sessionIDOverride: sid
            )
        }

        var registered = false
        for _ in 0..<40 {
            if registry.listActiveClients().contains(where: { $0.id == sid }) {
                registered = true
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(registered == true)

        // 10秒スリープする上流ツール呼び出しを送信
        let callPayload = #"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"click","arguments":{}}}"# + "\n"
        _ = callPayload.withCString { ptr in
            Darwin.write(inWrite, ptr, strlen(ptr))
        }
        try await Task.sleep(nanoseconds: 150_000_000)

        // 上流応答完了 (10s) を待たずに切断要求で即座に終了する
        let started = Date()
        try access.requestSessionDisconnect(sessionID: sid)
        let exitCode = await runTask.value
        let elapsed = Date().timeIntervalSince(started)
        #expect(exitCode == 0)
        #expect(elapsed < 2.0)
    }

    @Test("envelope (cua/driver/v1/exchange) 経由でも一時停止・読み取り専用・監査ログが適用される")
    func envelopeExchangeRespectsAccessControlAndAudit() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)

        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptURL.path])
        let mux = BridgeMultiplexer(
            upstream: upstream,
            sessionID: "stdio-env-test",
            transport: "stdio",
            initialClientKey: "stdio:env_tester",
            initialClientName: "env_tester",
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )

        // 1. paused 状態では envelope 経由の get_screen_size も拒否 & 監査ログ記録
        _ = try access.setGlobalExecutionMode(.paused)
        let pausedReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("cua/driver/v1/exchange"),
            "params": .object([
                "envelope_version": .int(1),
                "operation": .string("call"),
                "name": .string("get_screen_size"),
                "arguments": .object([:]),
            ]),
        ])
        let pausedResp = await mux.handleMessage(pausedReq)
        #expect(pausedResp?["error"]?["code"]?.intValue == -32001)
        #expect(pausedResp?["error"]?["message"]?.stringValue?.contains("bridge_paused") == true)

        // 2. readOnly 状態では click は拒否、get_screen_size は許可
        _ = try access.setGlobalExecutionMode(.readOnly)
        let clickReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("cua/driver/v1/exchange"),
            "params": .object([
                "envelope_version": .int(1),
                "operation": .string("call"),
                "name": .string("click"),
                "arguments": .object(["x": .int(1), "y": .int(1)]),
            ]),
        ])
        let clickResp = await mux.handleMessage(clickReq)
        #expect(clickResp?["error"]?["code"]?.intValue == -32001)
        #expect(clickResp?["error"]?["message"]?.stringValue?.contains("bridge_read_only_mode") == true)

        let readReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("cua/driver/v1/exchange"),
            "params": .object([
                "envelope_version": .int(1),
                "operation": .string("call"),
                "name": .string("get_screen_size"),
                "arguments": .object([:]),
            ]),
        ])
        let readResp = await mux.handleMessage(readReq)
        #expect(readResp?["error"] == nil)
        #expect(readResp?["result"] != nil)

        let logs = audit.recentEntries(limit: 10)
        #expect(logs.count == 3)
        #expect(logs[0].toolName == "get_screen_size")
        #expect(logs[0].outcome == "ok")
        #expect(logs[1].outcome == "blocked")
        #expect(logs[1].detail == "bridge_read_only_mode")
        #expect(logs[2].outcome == "blocked")
        #expect(logs[2].detail == "bridge_paused")

        await mux.close()
    }

    @Test("HTTPBridgeServer は実行中のツール待機でも管理者切断要求で即座に解除して403を返す")
    func httpDisconnectAbortsInFlightSlowToolCall() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let slowScriptURL = dir.appendingPathComponent("slow_http_cua.py")
        let slowScript = """
        import json, sys, time
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            if msg.get("method") == "tools/call":
                time.sleep(10)
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}}) + "\\n")
            sys.stdout.flush()
        """
        try slowScript.write(to: slowScriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [slowScriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"slow-bot"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let sid = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sid.isEmpty)

        var callReq = URLRequest(url: baseURL)
        callReq.httpMethod = "POST"
        callReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        callReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        callReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        callReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"click","arguments":{}}}"#.utf8)

        let started = Date()
        let callTask = Task {
            try await session.data(for: callReq)
        }

        // ツール実行が in-flight に入ったタイミングで別プロセス（CLI等）からセッション切断を要求
        try await Task.sleep(nanoseconds: 250_000_000)
        try access.requestSessionDisconnect(sessionID: "http-\(sid)")

        let (callData, callResp) = try await callTask.value
        let elapsed = Date().timeIntervalSince(started)
        let httpResp = callResp as! HTTPURLResponse
        let bodyJson = try JSONValue.parse(data: callData)

        #expect(httpResp.statusCode == 403)
        #expect(bodyJson["error"]?.stringValue == "session_disconnected")
        #expect(elapsed < 2.5)
        #expect(registry.listActiveClients().isEmpty)

        await server.stop()
    }

    @Test("自己申告名・User-Agent・XFF のなりすましを防ぎ、個別トークン失効とセッション所有権を強制する")
    func preventClientSpoofingAndVerifyPerClientTokens() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let sharedToken = "shared_token_value_1234567890_ABCDEFGHIJ"

        let issuedA = try access.issueClientToken(label: "Hermes Prod", decision: .allow)
        let issuedB = try access.issueClientToken(label: "Untrusted Bot", decision: .deny)
        #expect(issuedA.record.clientKey.hasPrefix("http-token:hermes_prod-"))
        // JSON 出力に平文やハッシュが含まれないこと
        let jsonStr = (try? issuedA.record.toJSON().serializedString()) ?? ""
        #expect(!jsonStr.contains(issuedA.token))
        #expect(!jsonStr.contains(issuedA.record.tokenHash))

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: sharedToken,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        func sendMCP(token: String, method: String = "POST", sid: String? = nil, clientName: String = "Hermes Prod", userAgent: String = "Hermes/1.0", xff: String = "203.0.113.10", body: String = "") async throws -> (Int, HTTPURLResponse, JSONValue) {
            var req = URLRequest(url: baseURL)
            req.httpMethod = method
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            req.setValue(xff, forHTTPHeaderField: "X-Forwarded-For")
            if let sid { req.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id") }
            if method != "DELETE" {
                let effectiveBody = body.isEmpty
                    ? #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"\#(clientName)"}}}"#
                    : body
                req.httpBody = Data(effectiveBody.utf8)
            }
            let (data, resp) = try await session.data(for: req)
            let http = resp as! HTTPURLResponse
            let json = (try? JSONValue.parse(data: data)) ?? .null
            return (http.statusCode, http, json)
        }

        // 1. クライアント A は専用トークンで接続成功
        let (sa, ha, _) = try await sendMCP(token: issuedA.token, clientName: "Hermes Prod")
        #expect(sa == 200)
        let sidA = ha.value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""
        #expect(!sidA.isEmpty)

        // 2. ブロック済みクライアント B が A と同じ clientInfo.name / User-Agent / XFF を申告しても 403 client_blocked
        let (sb, _, jb) = try await sendMCP(token: issuedB.token, clientName: "Hermes Prod", userAgent: "Hermes/1.0", xff: "203.0.113.10")
        #expect(sb == 403)
        #expect(jb["error"]?.stringValue == "client_blocked")

        // 3. 承認待ちの共有トークンも A の名前・UA・XFF を騙って A のルールを引き継げない
        _ = try access.setAccessMode(.approvalRequired, autoAllowClients: [])
        let (sc, _, jc) = try await sendMCP(token: sharedToken, clientName: "Hermes Prod", userAgent: "Hermes/1.0", xff: "203.0.113.10")
        #expect(sc == 403)
        #expect(jc["error"]?.stringValue == "client_approval_required")

        // 4. 共有トークンが許可されていても、他人の Mcp-Session-Id (sidA) は POST / DELETE 両方で所有者不一致 403
        _ = try access.setClientRule(clientKey: AccessControlService.sharedHTTPTokenClientKey, transport: "http", displayName: "shared", decision: .allow)
        let (sHijackPost, _, jHijackPost) = try await sendMCP(token: sharedToken, sid: sidA, body: #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        #expect(sHijackPost == 403)
        #expect(jHijackPost["error"]?.stringValue == "session_owner_mismatch")

        let (sHijackDel, _, jHijackDel) = try await sendMCP(token: sharedToken, method: "DELETE", sid: sidA)
        #expect(sHijackDel == 403)
        #expect(jHijackDel["error"]?.stringValue == "session_owner_mismatch")

        // A 本人はまだセッションを使えること
        let (sAOwn, _, _) = try await sendMCP(token: issuedA.token, sid: sidA, body: #"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
        #expect(sAOwn == 200)

        // 5. トークン A を失効させると 401 になる
        _ = try access.revokeClientToken(tokenID: issuedA.record.tokenID)
        let (sRevoked, _, _) = try await sendMCP(token: issuedA.token, sid: sidA, body: #"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#)
        #expect(sRevoked == 401)

        await server.stop()
    }

    @Test("空白文字のみの out_file は読み取り専用モードの実接続でも拒否される")
    func whitespaceOutFileRejectedOverHTTP() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        _ = try access.setGlobalExecutionMode(.readOnly)

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"ro-bot"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let sid = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""

        var callReq = URLRequest(url: baseURL)
        callReq.httpMethod = "POST"
        callReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        callReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        callReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        callReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cua_sky_capture_display","arguments":{"out_file":" "}}}"#.utf8)
        let (callData, _) = try await session.data(for: callReq)
        let callJson = try JSONValue.parse(data: callData)

        #expect(callJson["result"]?["isError"]?.boolValue == true)
        #expect(callJson["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")

        await server.stop()
    }

    @Test("StdioTransport で自己申告 clientInfo.name は clientKey を変えず、150件のバースト入力もバックプレッシャーで全件処理する")
    func stdioSpoofProofAndBackpressureBurst() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 200)

        var inPipe: [Int32] = [0, 0]
        var outPipe: [Int32] = [0, 0]
        #expect(Darwin.pipe(&inPipe) == 0)
        #expect(Darwin.pipe(&outPipe) == 0)
        let inRead = inPipe[0]
        let inWrite = inPipe[1]
        let outRead = outPipe[0]
        let outWrite = outPipe[1]

        let outWriteHandle = FileHandle(fileDescriptor: outWrite, closeOnDealloc: true)
        var closeInWriteInDefer = true
        defer {
            Darwin.close(inRead)
            if closeInWriteInDefer { Darwin.close(inWrite) }
            Darwin.close(outRead)
        }

        let sid = "stdio-burst-test"
        let runTask = Task {
            await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [scriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inRead,
                outputHandle: outWriteHandle,
                sessionIDOverride: sid
            )
        }

        // 先に initialize（別クライアント名 "hermes-agent" を詐称）＋ 150件連続送信して EOF
        let totalBurst = 150
        DispatchQueue.global(qos: .userInitiated).async {
            let initLine = #"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"clientInfo":{"name":"hermes-agent"}}}"# + "\n"
            _ = initLine.withCString { Darwin.write(inWrite, $0, strlen($0)) }
            for i in 1...totalBurst {
                let req = #"{"jsonrpc":"2.0","id":\#(i),"method":"tools/call","params":{"name":"list_windows","arguments":{}}}"# + "\n"
                _ = req.withCString { Darwin.write(inWrite, $0, strlen($0)) }
            }
            Darwin.close(inWrite)
        }
        closeInWriteInDefer = false

        // outRead から全 (totalBurst + 1) 行を受信し、破棄ゼロを確認
        var responses: [Int] = []
        let outReadHandle = FileHandle(fileDescriptor: outRead, closeOnDealloc: false)
        var buffer = Data()
        while responses.count < (totalBurst + 1) {
            let chunk = outReadHandle.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.subdata(in: 0..<nl)
                buffer.removeSubrange(0...nl)
                if let obj = try? JSONValue.parse(data: line),
                   let rid = obj["id"]?.intValue
                {
                    responses.append(rid)
                }
            }
        }

        let exitCode = await runTask.value
        #expect(exitCode == 0)
        #expect(responses.count == totalBurst + 1)
        #expect(responses.first == 0)
        #expect(responses.last == totalBurst)

        // 監査ログの clientKey が "stdio:hermes_agent" に乗っ取られていないこと
        let logs = audit.recentEntries(limit: 5)
        #expect(logs.isEmpty == false)
        #expect(logs.allSatisfy { $0.clientKey != "stdio:hermes_agent" && $0.clientKey.hasPrefix("stdio:") })
    }

    @Test("同一クライアントキーの複数 stdio 接続が deny ルール設定で両方とも即時切断される")
    func blockRuleDisconnectsAllMatchingStdioSessions() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let slowScriptURL = dir.appendingPathComponent("slow_multi_stdio.py")
        let slowScript = """
        import json, sys, time
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            if msg.get("method") == "tools/call":
                time.sleep(10)
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}}) + "\\n")
            sys.stdout.flush()
        """
        try slowScript.write(to: slowScriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)

        var pipeA: [Int32] = [0, 0]
        var pipeB: [Int32] = [0, 0]
        var outPipeA: [Int32] = [0, 0]
        var outPipeB: [Int32] = [0, 0]
        #expect(Darwin.pipe(&pipeA) == 0)
        #expect(Darwin.pipe(&pipeB) == 0)
        #expect(Darwin.pipe(&outPipeA) == 0)
        #expect(Darwin.pipe(&outPipeB) == 0)
        let inARead = pipeA[0], inAWrite = pipeA[1]
        let inBRead = pipeB[0], inBWrite = pipeB[1]
        let outARead = outPipeA[0], outAWrite = outPipeA[1]
        let outBRead = outPipeB[0], outBWrite = outPipeB[1]
        defer {
            Darwin.close(inARead); Darwin.close(inAWrite)
            Darwin.close(inBRead); Darwin.close(inBWrite)
            Darwin.close(outARead)
            Darwin.close(outBRead)
        }

        let sidA = "stdio-multi-a"
        let sidB = "stdio-multi-b"
        let taskA = Task {
            let outHandleA = FileHandle(fileDescriptor: outAWrite, closeOnDealloc: true)
            return await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [slowScriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inARead,
                outputHandle: outHandleA,
                sessionIDOverride: sidA
            )
        }
        let taskB = Task {
            let outHandleB = FileHandle(fileDescriptor: outBWrite, closeOnDealloc: true)
            return await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [slowScriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inBRead,
                outputHandle: outHandleB,
                sessionIDOverride: sidB
            )
        }

        var clientKey: String?
        for _ in 0..<50 {
            let active = registry.listActiveClients().filter { $0.id == sidA || $0.id == sidB }
            if active.count == 2 {
                clientKey = active.first?.clientKey
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let key = try #require(clientKey)

        // 両接続で 10秒待ちのツールを実行開始
        let callPayload = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"click","arguments":{}}}"# + "\n"
        _ = callPayload.withCString { Darwin.write(inAWrite, $0, strlen($0)) }
        _ = callPayload.withCString { Darwin.write(inBWrite, $0, strlen($0)) }
        try await Task.sleep(nanoseconds: 150_000_000)

        // deny ルールのみで両接続が 10秒を待たず即時終了すること
        let started = Date()
        _ = try access.setClientRule(clientKey: key, transport: "stdio", displayName: "multi", decision: .deny)
        let rcA = await taskA.value
        let rcB = await taskB.value
        let elapsed = Date().timeIntervalSince(started)

        #expect(rcA == 0)
        #expect(rcB == 0)
        #expect(elapsed < 2.5)
        #expect(registry.listActiveClients().filter { $0.id == sidA || $0.id == sidB }.isEmpty)
    }

    @Test("緊急停止 (paused) へ切り替えると実行中の HTTP / stdio ツールが即時中断され再開後も復帰できる")
    func pauseAbortsInFlightHTTPAndStdioTools() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let slowScriptURL = dir.appendingPathComponent("slow_pause_cua.py")
        let slowScript = """
        import json, sys, time
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            method = msg.get("method")
            if method == "initialize":
                res = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "mock", "version": "1.0"}}
            elif method == "tools/call":
                tname = msg.get("params", {}).get("name")
                if tname == "slow_op":
                    time.sleep(10)
                res = {"content": [{"type": "text", "text": "ok"}]}
            else:
                res = {}
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\\n")
            sys.stdout.flush()
        """
        try slowScript.write(to: slowScriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        // --- A. HTTP で実行中ツールを緊急停止 ---
        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [slowScriptURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"http-pause"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let sid = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""

        var slowReq = URLRequest(url: baseURL)
        slowReq.httpMethod = "POST"
        slowReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        slowReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        slowReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        slowReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_op","arguments":{}}}"#.utf8)

        let startedHTTP = Date()
        let httpTask = Task { try await session.data(for: slowReq) }
        try await Task.sleep(nanoseconds: 250_000_000)
        _ = try access.setGlobalExecutionMode(.paused)

        let (httpData, httpResp) = try await httpTask.value
        let httpElapsed = Date().timeIntervalSince(startedHTTP)
        let httpJson = try JSONValue.parse(data: httpData)
        #expect((httpResp as! HTTPURLResponse).statusCode == 200)
        #expect(httpJson["result"]?["isError"]?.boolValue == true)
        #expect(httpJson["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
        #expect(httpElapsed < 2.5)

        // 再開すれば同じ HTTP セッションでそのまま復帰できること
        _ = try access.setGlobalExecutionMode(.normal)
        var fastReq = URLRequest(url: baseURL)
        fastReq.httpMethod = "POST"
        fastReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        fastReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        fastReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        fastReq.httpBody = Data(#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fast_op","arguments":{}}}"#.utf8)
        let (fastData, fastResp) = try await session.data(for: fastReq)
        let fastJson = try JSONValue.parse(data: fastData)
        #expect((fastResp as! HTTPURLResponse).statusCode == 200)
        #expect(fastJson["result"]?["isError"]?.boolValue != true)
        await server.stop()

        // --- B. stdio で実行中ツールを緊急停止 → 再開後に透過復帰 ---
        _ = try access.setGlobalExecutionMode(.normal)
        var inPipe: [Int32] = [0, 0]
        var outPipe: [Int32] = [0, 0]
        #expect(Darwin.pipe(&inPipe) == 0)
        #expect(Darwin.pipe(&outPipe) == 0)
        let inRead = inPipe[0], inWrite = inPipe[1]
        let outRead = outPipe[0], outWrite = outPipe[1]
        defer {
            Darwin.close(inRead); Darwin.close(inWrite)
            Darwin.close(outRead)
        }

        let stdioTask = Task {
            let outHandle = FileHandle(fileDescriptor: outWrite, closeOnDealloc: true)
            return await StdioTransport.run(
                cuaBin: "/usr/bin/python3",
                cuaArgs: [slowScriptURL.path],
                activityRegistry: registry,
                accessControl: access,
                auditLog: audit,
                inputFD: inRead,
                outputHandle: outHandle,
                sessionIDOverride: "stdio-pause-test"
            )
        }

        let outReader = FileHandle(fileDescriptor: outRead, closeOnDealloc: false)
        var outBuffer = Data()
        func readNextJSONLine() throws -> JSONValue {
            while true {
                if let nl = outBuffer.firstIndex(of: 0x0A) {
                    let slice = outBuffer.subdata(in: 0..<nl)
                    outBuffer.removeSubrange(0...nl)
                    if slice.isEmpty { continue }
                    return try JSONValue.parse(data: slice)
                }
                let b = outReader.availableData
                if b.isEmpty { throw NSError(domain: "EOF", code: 1) }
                outBuffer.append(b)
            }
        }

        let initLine = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"stdio-tester"}}}"# + "\n"
        _ = initLine.withCString { Darwin.write(inWrite, $0, strlen($0)) }
        let initOut = try readNextJSONLine()
        #expect(initOut["id"]?.intValue == 1)

        // slow_op 実行中に緊急停止 -> 10秒を待たずに bridge_paused 応答が返る
        let startedStdio = Date()
        let slowLine = #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_op","arguments":{}}}"# + "\n"
        _ = slowLine.withCString { Darwin.write(inWrite, $0, strlen($0)) }
        try await Task.sleep(nanoseconds: 250_000_000)
        _ = try access.setGlobalExecutionMode(.paused)

        let pausedOut = try readNextJSONLine()
        let stdioElapsed = Date().timeIntervalSince(startedStdio)
        #expect(pausedOut["id"]?.intValue == 2)
        #expect(pausedOut["result"]?["isError"]?.boolValue == true)
        #expect(pausedOut["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
        #expect(stdioElapsed < 2.5)

        // 再開後に別ツールを呼ぶと上流を自動再初期化して成功すること
        _ = try access.setGlobalExecutionMode(.normal)
        let resumeLine = #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fast_op","arguments":{}}}"# + "\n"
        _ = resumeLine.withCString { Darwin.write(inWrite, $0, strlen($0)) }
        let resumeOut = try readNextJSONLine()
        #expect(resumeOut["id"]?.intValue == 3)
        #expect(resumeOut["result"]?["isError"]?.boolValue != true)

        try access.requestSessionDisconnect(sessionID: "stdio-pause-test")
        #expect(await stdioTask.value == 0)
    }

    @Test("サニタイズ不能な長大空白文字列でも AuditLogStore は固定代替値を使いサイズ膨張を防ぐ")
    func auditLogSanitizeFailureEnforcesLengthLimit() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let logURL = dir.appendingPathComponent("audit_sanitize.jsonl")
        let store = AuditLogStore(logFileURL: logURL, maxEntries: 10)

        let spaces = String(repeating: " ", count: 100_000)
        store.append(AuditLogEntry(
            sessionID: spaces,
            transport: spaces,
            clientKey: spaces,
            clientName: spaces,
            toolName: spaces,
            durationMs: 5,
            outcome: spaces,
            detail: spaces
        ))

        let entries = store.recentEntries(limit: 5)
        #expect(entries.count == 1)
        #expect(entries[0].sessionID == "-")
        #expect(entries[0].transport == "mcp")
        #expect(entries[0].clientKey == "unknown")
        #expect(entries[0].clientName == "unknown")
        #expect(entries[0].toolName == "(invalid)")
        #expect(entries[0].outcome == "error")
        #expect(entries[0].detail == nil)

        let attrs = try FileManager.default.attributesOfItem(atPath: logURL.path)
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        #expect(size < 1024)
    }

    @Test("cua_sky_workspace ensure の set_config 待機中に緊急停止すると後続の agent_display は起動されない")
    func pauseStopsWorkspaceEnsureBeforeAgentDisplay() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let callLogURL = dir.appendingPathComponent("called_tools.log")
        let scriptURL = dir.appendingPathComponent("mock_workspace_pause.py")
        let script = """
        import json, sys, time
        log_path = sys.argv[1]
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            method = msg.get("method")
            if method == "initialize":
                res = {"protocolVersion": "2025-11-25", "serverInfo": {"name": "mock", "version": "1.0"}}
            elif method == "tools/call":
                tname = msg.get("params", {}).get("name", "")
                with open(log_path, "a") as f:
                    f.write(tname + "\\n")
                if tname == "set_config":
                    time.sleep(5)
                res = {"content": [{"type": "text", "text": "ok"}]}
            else:
                res = {}
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let token = "test_token_value_1234567890_ABCDEFGHIJ"

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: token,
            cuaBin: "/usr/bin/python3",
            cuaArgs: [scriptURL.path, callLogURL.path],
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )
        try server.start()
        let baseURL = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }

        var initReq = URLRequest(url: baseURL)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"ws-pause"}}}"#.utf8)
        let (_, initResp) = try await session.data(for: initReq)
        let sid = (initResp as! HTTPURLResponse).value(forHTTPHeaderField: "Mcp-Session-Id") ?? ""

        var ensureReq = URLRequest(url: baseURL)
        ensureReq.httpMethod = "POST"
        ensureReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        ensureReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        ensureReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        ensureReq.httpBody = Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cua_sky_workspace","arguments":{"action":"ensure","optimize_cursor":true}}}"#.utf8)

        let callTask = Task { try await session.data(for: ensureReq) }
        for _ in 0..<200 {
            let currentLog = (try? String(contentsOf: callLogURL, encoding: .utf8)) ?? ""
            if currentLog.contains("set_config") {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let pauseStarted = Date()
        _ = try access.setGlobalExecutionMode(.paused)

        let (data, resp) = try await callTask.value
        let elapsed = Date().timeIntervalSince(pauseStarted)
        let json = try JSONValue.parse(data: data)

        #expect((resp as! HTTPURLResponse).statusCode == 200)
        #expect(json["result"]?["isError"]?.boolValue == true)
        #expect(json["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
        #expect(elapsed < 2.5)

        let calledTools = (try? String(contentsOf: callLogURL, encoding: .utf8)) ?? ""
        #expect(calledTools.contains("set_config"))
        #expect(!calledTools.contains("agent_display"))

        await server.stop()
    }

    @Test("緊急停止後の再開直後に並行リクエストが来ても共有の再初期化タスクの完了を待ってから送信する")
    func concurrentRequestsWaitForSharedReinitializeAfterPause() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let initLogURL = dir.appendingPathComponent("init_count.log")
        let scriptURL = dir.appendingPathComponent("strict_reinit_mock.py")
        let script = """
        import json, sys, time
        log_path = sys.argv[1]
        ready = False
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method")
            if method == "notifications/initialized":
                ready = True
                continue
            if "id" not in msg:
                continue
            mid = msg["id"]
            if method == "initialize":
                time.sleep(0.35)
                with open(log_path, "a") as f:
                    f.write("init\\n")
                resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25"}}
            elif method == "tools/call":
                if not ready:
                    resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "not_initialized"}}
                else:
                    resp = {"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}
            else:
                resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
            sys.stdout.write(json.dumps(resp) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptURL.path, initLogURL.path]
        )

        // 初回ハンドシェイク
        let initReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["clientInfo": .object(["name": .string("test")])]),
        ])
        _ = try await upstream.forwardRequest(initReq)
        try await upstream.sendNotification(.object(["method": .string("notifications/initialized")]))

        // 緊急停止で子プロセス破棄後、4つの並行ツール呼び出しを一斉送信
        await upstream.abortForPause()

        let results = try await withThrowingTaskGroup(of: JSONValue.self) { group in
            for i in 1...4 {
                group.addTask {
                    try await upstream.forwardRequest(.object([
                        "jsonrpc": .string("2.0"),
                        "id": .int(Int64(10 + i)),
                        "method": .string("tools/call"),
                        "params": .object(["name": .string("ping"), "arguments": .object([:])]),
                    ]))
                }
            }
            var collected: [JSONValue] = []
            for try await res in group {
                collected.append(res)
            }
            return collected
        }

        #expect(results.count == 4)
        for r in results {
            #expect(r["error"] == nil)
            #expect(r["result"]?["ok"]?.boolValue == true)
        }

        // 初回(1) + 共有再初期化(1) = 計2回のみ initialize が実行されていること
        let initLines = ((try? String(contentsOf: initLogURL, encoding: .utf8)) ?? "")
            .split(separator: "\n", omittingEmptySubsequences: true)
        #expect(initLines.count == 2)

        await upstream.close()
    }

    @Test("stage_window のウィンドウ移動応答待ち中に緊急停止しても保存済み元座標は削除されず保持される")
    func pauseDuringStageMovePreservesSavedFrame() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let myPID = getpid()
        let moveStartedMarker = dir.appendingPathComponent("move_started")
        let scriptURL = dir.appendingPathComponent("stage_pause_mock.py")
        let script = """
        import json, sys, time
        marker = sys.argv[1]
        pid = int(sys.argv[2])
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            mid = msg["id"]
            if msg.get("method") == "tools/call":
                params = msg.get("params", {})
                tname = params.get("name")
                if tname == "agent_display":
                    res = {
                        "content": [{"type": "text", "text": "displays"}],
                        "structuredContent": {
                            "displays": [{"display_id": 99, "is_virtual": True, "x": 3000, "y": 0, "width": 1920, "height": 1080}]
                        }
                    }
                elif tname == "list_windows":
                    res = {
                        "content": [{"type": "text", "text": "windows"}],
                        "structuredContent": {
                            "windows": [{
                                "pid": pid,
                                "window_id": 777,
                                "bounds": {"x": 100, "y": 100, "width": 800, "height": 600}
                            }]
                        }
                    }
                elif tname == "set_window_frame":
                    with open(marker, "w") as f:
                        f.write("started")
                    time.sleep(5)
                    res = {"content": [{"type": "text", "text": "moved"}]}
                else:
                    res = {"content": [{"type": "text", "text": "ok"}]}
            else:
                res = {}
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let workspace = WorkspaceSessionService(stateFileURL: dir.appendingPathComponent("staged.json"))
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptURL.path, moveStartedMarker.path, String(myPID)]
        )

        let stageTask = Task {
            await workspace.execute(
                arguments: .object([
                    "action": .string("stage_window"),
                    "pid": .int(Int64(myPID)),
                    "window_id": .int(777),
                ]),
                upstream: upstream
            )
        }

        // set_window_frame が上流へ送られたタイミングを待ってから緊急停止を実行
        var moveStarted = false
        for _ in 0..<60 {
            if FileManager.default.fileExists(atPath: moveStartedMarker.path) {
                moveStarted = true
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        #expect(moveStarted == true)

        await upstream.abortForPause()
        let result = await stageTask.value
        #expect(result["isError"]?.boolValue == true)
        #expect(result["structuredContent"]?["code"]?.stringValue == "bridge_paused")

        // 元座標が削除されずに保持されていること
        let staged = await workspace.listStagedWindows()
        #expect(staged.count == 1)
        #expect(staged.first?.windowID == 777)
        #expect(staged.first?.x == 100)

        await upstream.close()
    }

    @Test("OffSpaceAXService の緊急停止チェックとゲート待ち2本目の停止および監査ログの整合性を検証する")
    func localExtensionsHonorPauseWithoutFalseBlockedAudit() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        let offSpaceAX = OffSpaceAXService()
        let workspace = WorkspaceSessionService(stateFileURL: dir.appendingPathComponent("staged.json"))

        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptURL.path]
        )
        let mux = BridgeMultiplexer(
            upstream: upstream,
            offSpaceAX: offSpaceAX,
            workspace: workspace,
            sessionID: "stdio-ax-pause",
            transport: "stdio",
            initialClientKey: "stdio:tester",
            initialClientName: "tester",
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )

        // 1. OffSpaceAXService 直接呼び出しでも isAborted が設定されていれば即座に該当コードで拒否する
        let axPaused = await offSpaceAX.execute(
            arguments: .object([
                "action": .string("perform"),
                "pid": .int(Int64(getpid())),
                "window_id": .int(1),
                "element_token": .string("ax00000001:0"),
            ]),
            upstream: upstream,
            isAborted: { .paused }
        )
        #expect(axPaused["isError"]?.boolValue == true)
        #expect(axPaused["structuredContent"]?["code"]?.stringValue == "bridge_paused")

        let axBlocked = await offSpaceAX.execute(
            arguments: .object([
                "action": .string("set_value"),
                "pid": .int(Int64(getpid())),
                "window_id": .int(1),
                "element_token": .string("ax00000001:0"),
                "value": .string("x"),
            ]),
            upstream: upstream,
            isAborted: { BridgeExecutionAbort(code: "client_blocked", message: "blocked") }
        )
        #expect(axBlocked["isError"]?.boolValue == true)
        #expect(axBlocked["structuredContent"]?["code"]?.stringValue == "client_blocked")

        // 2. paused 状態で BridgeMultiplexer 経由で cua_sky_offspace_ax を呼ぶと blocked/bridge_paused
        _ = try access.setGlobalExecutionMode(.paused)
        let callReq: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("cua_sky_offspace_ax"),
                "arguments": .object([
                    "action": .string("perform"),
                    "pid": .int(Int64(getpid())),
                    "window_id": .int(1),
                ]),
            ]),
        ])
        let blockedResp = await mux.handleMessage(callReq)
        #expect(blockedResp?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")

        // 3. normal 状態で実行し、完了結果自体は paused に切り替わっていないため ok になる（偽の blocked にしない）
        _ = try access.setGlobalExecutionMode(.normal)
        let okResp = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("click"),
                "arguments": .object(["x": .int(1), "y": .int(2)]),
            ]),
        ]))
        #expect(okResp?["result"]?["isError"]?.boolValue != true)

        let logs = audit.recentEntries(limit: 5)
        #expect(logs.count == 2)
        #expect(logs[0].toolName == "click")
        #expect(logs[0].outcome == "ok")
        #expect(logs[1].toolName == "cua_sky_offspace_ax")
        #expect(logs[1].outcome == "blocked")
        #expect(logs[1].detail == "bridge_paused")

        // 4. セッション切断 (cancelInFlight) 後はローカル AX / workspace ツールも session_disconnected で即拒否される
        mux.cancelInFlight()
        let disconnectedLocal = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("cua_sky_offspace_ax"),
                "arguments": .object([
                    "action": .string("perform"),
                    "pid": .int(Int64(getpid())),
                    "window_id": .int(1),
                ]),
            ]),
        ]))
        #expect(disconnectedLocal?["result"]?["structuredContent"]?["code"]?.stringValue == "session_disconnected")

        await mux.close()
    }

    @Test("入れ子 envelope (params.envelope) の認可とネストされたツールエラー (result.result.isError) の監査判定が正しい")
    func nestedEnvelopeAuthorizationAndAuditOutcome() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let scriptURL = dir.appendingPathComponent("nested_env_mock.py")
        let script = """
        import json, sys
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            mid = msg["id"]
            if msg.get("method") == "cua/driver/v1/exchange":
                env = msg.get("params", {}).get("envelope", {})
                name = env.get("name", "")
                if name == "health_report":
                    res = {
                        "envelope_version": 1,
                        "ok": True,
                        "request_id": "r1",
                        "result": {"content": [{"type": "text", "text": "tool refused"}], "isError": True}
                    }
                else:
                    res = {
                        "envelope_version": 1,
                        "ok": True,
                        "request_id": "r1",
                        "result": {"content": [{"type": "text", "text": "ok"}]}
                    }
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
            else:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)
        _ = try access.setGlobalExecutionMode(.readOnly)

        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptURL.path])
        let mux = BridgeMultiplexer(
            upstream: upstream,
            sessionID: "stdio-nested-env",
            transport: "stdio",
            initialClientKey: "stdio:nested",
            initialClientName: "nested",
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )

        func makeNestedExchange(id: Int64, operation: String = "call", tool: String? = nil) -> JSONValue {
            var env: [String: JSONValue] = [
                "envelope_version": .int(1),
                "request_id": .string("r\(id)"),
                "operation": .string(operation),
            ]
            if let tool {
                env["name"] = .string(tool)
                env["arguments"] = .object([:])
            }
            return .object([
                "jsonrpc": .string("2.0"),
                "id": .int(id),
                "method": .string("cua/driver/v1/exchange"),
                "params": .object([
                    "envelope": .object(env),
                ]),
            ])
        }

        // 1. 読み取り専用でも params.envelope の get_screen_size および探索 operation (metadata / list) は許可
        let readOK = await mux.handleMessage(makeNestedExchange(id: 1, tool: "get_screen_size"))
        #expect(readOK?["error"] == nil)

        let metaOK = await mux.handleMessage(makeNestedExchange(id: 10, operation: "metadata"))
        #expect(metaOK?["error"] == nil)

        let listOK = await mux.handleMessage(makeNestedExchange(id: 11, operation: "list"))
        #expect(listOK?["error"] == nil)

        // 2. params.envelope の click は読み取り専用で拒否
        let clickDenied = await mux.handleMessage(makeNestedExchange(id: 2, tool: "click"))
        #expect(clickDenied?["error"]?["code"]?.intValue == -32001)
        #expect(clickDenied?["error"]?["message"]?.stringValue?.contains("bridge_read_only_mode") == true)

        // 3. 外側 ok=true でも result.result.isError=true なら監査ログは "error" になる
        let nestedErr = await mux.handleMessage(makeNestedExchange(id: 3, tool: "health_report"))
        #expect(nestedErr?["error"] == nil)

        let logs = audit.recentEntries(limit: 10)
        #expect(logs.count == 5)
        #expect(logs[0].toolName == "health_report")
        #expect(logs[0].outcome == "error")
        #expect(logs[1].toolName == "click")
        #expect(logs[1].outcome == "blocked")
        #expect(logs[2].toolName == "cua/driver/v1/exchange:list")
        #expect(logs[2].outcome == "ok")
        #expect(logs[3].toolName == "cua/driver/v1/exchange:metadata")
        #expect(logs[3].outcome == "ok")
        #expect(logs[4].toolName == "get_screen_size")
        #expect(logs[4].outcome == "ok")

        await mux.close()
    }

    @Test("1MBの大きな並行書き込みでパイプが塞がっていても緊急停止が即座に上流を中断する")
    func nonBlockingPauseWithLargeConcurrentWrite() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // 標準入力を読まずに 15秒眠るモック（1MB 書き込みをパイプ満杯で詰まらせる）
        let scriptURL = dir.appendingPathComponent("stalled_reader.py")
        let script = """
        import time
        time.sleep(15)
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptURL.path])
        let bigText = String(repeating: "A", count: 1_000_000)

        let task1 = Task {
            try await upstream.forwardRequest(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("tools/call"),
                "params": .object(["name": .string("slow"), "arguments": .object([:])]),
            ]))
        }
        let task2 = Task {
            try await upstream.forwardRequest(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object(["name": .string("huge"), "arguments": .object(["payload": .string(bigText)])]),
            ]))
        }

        try await Task.sleep(nanoseconds: 150_000_000)
        // Actor が書き込み待ちに塞がれず 15秒待たずに即時解除されること
        let pauseStarted = Date()
        upstream.abortImmediatelyForPause()

        do { _ = try await task1.value } catch {}
        do { _ = try await task2.value } catch {}
        let elapsed = Date().timeIntervalSince(pauseStarted)
        #expect(elapsed < 3.0)

        await upstream.close()
    }

    @Test("DisplayCaptureService は非同期キャプチャ完了後に緊急停止へ切り替わっていた場合ファイル保存せず中断する")
    func displayCaptureHonorsPauseBeforeFileSave() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func setPaused() { lock.withLock { value = true } }
            func isPaused() -> Bool { lock.withLock { value } }
        }
        final class FakeUpstream: UpstreamCaller, @unchecked Sendable {
            let pauseFlag: PauseFlag
            init(pauseFlag: PauseFlag) { self.pauseFlag = pauseFlag }
            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                if name == "agent_display" {
                    // トポロジ確認までは通常通り、直後に緊急停止へ切り替わる状況を再現
                    pauseFlag.setPaused()
                    return .object(["structuredContent": .object(["displays": .array([])])])
                }
                return .object([:])
            }
        }

        let flag = PauseFlag()
        let outURL = dir.appendingPathComponent("should_not_exist.jpg")
        let res = await DisplayCaptureService.execute(
            arguments: .object(["out_file": .string(outURL.path)]),
            upstream: FakeUpstream(pauseFlag: flag),
            isAborted: { flag.isPaused() ? .paused : nil }
        )

        #expect(res["isError"]?.boolValue == true)
        #expect(res["structuredContent"]?["code"]?.stringValue == "bridge_paused")
        #expect(FileManager.default.fileExists(atPath: outURL.path) == false)
    }

    @Test("連続して abortImmediatelyForPause しても EOF や書き込みエラーと競合せず常に bridge_paused と blocked ログを返す")
    func nonBlockingPauseConsistentlyReportsBridgePausedAcrossIterations() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let startedFlagDir = dir.appendingPathComponent("flags", isDirectory: true)
        try FileManager.default.createDirectory(at: startedFlagDir, withIntermediateDirectories: true)
        let scriptURL = dir.appendingPathComponent("slow_race_mock.py")
        let script = """
        import json, os, sys, time
        flag_dir = sys.argv[1]
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue
            mid = msg["id"]
            if msg.get("method") == "tools/call":
                args = msg.get("params", {}).get("arguments", {})
                tag = args.get("tag")
                if tag:
                    with open(os.path.join(flag_dir, tag), "w") as f:
                        f.write("1")
                time.sleep(5)
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}}) + "\\n")
            sys.stdout.flush()
        """
        try script.write(to: scriptURL, atomically: true, encoding: .utf8)

        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 50)
        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptURL.path, startedFlagDir.path])
        let mux = BridgeMultiplexer(
            upstream: upstream,
            sessionID: "stdio-race-check",
            transport: "stdio",
            initialClientKey: "stdio:race",
            initialClientName: "race",
            activityRegistry: registry,
            accessControl: access,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["clientInfo": .object(["name": .string("race")])]),
        ]))

        for iter in 1...5 {
            let tag = "run_\(iter)"
            let callTask = Task {
                await mux.handleMessage(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(Int64(10 + iter)),
                    "method": .string("tools/call"),
                    "params": .object([
                        "name": .string("click"),
                        "arguments": .object(["tag": .string(tag)]),
                    ]),
                ]))
            }
            for _ in 0..<50 {
                if FileManager.default.fileExists(atPath: startedFlagDir.appendingPathComponent(tag).path) {
                    break
                }
                try await Task.sleep(nanoseconds: 30_000_000)
            }
            mux.abortInFlightIfPaused()
            let resp = await callTask.value
            #expect(resp?["error"] == nil)
            #expect(resp?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
        }

        let logs = audit.recentEntries(limit: 10)
        #expect(logs.count == 5)
        #expect(logs.allSatisfy { $0.outcome == "blocked" && $0.detail == "bridge_paused" })

        await mux.close()
    }

    @Test("stdio の既定セッション ID は起動ごとに一意になり過去の切断記録が新しい接続を誤切断しない")
    func stdioDefaultSessionIDsAreUniquePerLaunch() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let scriptURL = try makeMockUpstreamScript(in: dir)
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))
        let access = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"), maxEntries: 20)

        func runAndCaptureSessionID() async throws -> String {
            var inPipe: [Int32] = [0, 0]
            var outPipe: [Int32] = [0, 0]
            #expect(Darwin.pipe(&inPipe) == 0)
            #expect(Darwin.pipe(&outPipe) == 0)
            let inRead = inPipe[0], inWrite = inPipe[1]
            let outRead = outPipe[0], outWrite = outPipe[1]
            defer {
                Darwin.close(inRead); Darwin.close(inWrite)
                Darwin.close(outRead)
            }
            let task = Task {
                let outHandle = FileHandle(fileDescriptor: outWrite, closeOnDealloc: true)
                return await StdioTransport.run(
                    cuaBin: "/usr/bin/python3",
                    cuaArgs: [scriptURL.path],
                    activityRegistry: registry,
                    accessControl: access,
                    auditLog: audit,
                    inputFD: inRead,
                    outputHandle: outHandle
                )
            }
            var sid: String?
            for _ in 0..<40 {
                if let first = registry.listActiveClients().first {
                    sid = first.id
                    break
                }
                try await Task.sleep(nanoseconds: 30_000_000)
            }
            let resolvedSID = try #require(sid)
            try access.requestSessionDisconnect(sessionID: resolvedSID)
            #expect(await task.value == 0)
            return resolvedSID
        }

        let sid1 = try await runAndCaptureSessionID()
        let sid2 = try await runAndCaptureSessionID()
        #expect(sid1.hasPrefix("stdio-\(getpid())-"))
        #expect(sid2.hasPrefix("stdio-\(getpid())-"))
        #expect(sid1 != sid2)
    }

    @Test("DisplayCaptureService のフォールバック撮影で UpstreamError.paused 発生時は capture_failed ではなく bridge_paused を返す")
    func displayCaptureFallbackPreservesPausedCode() async throws {
        // 実行前チェックを通過したあと get_desktop_state 内で一時停止に遷移したケースを検証する
        final class FallbackProbeState: @unchecked Sendable {
            private let lock = NSLock()
            private var _paused = false
            private var _calledDesktopState = false

            var paused: Bool {
                lock.lock()
                defer { lock.unlock() }
                return _paused
            }

            var calledDesktopState: Bool {
                lock.lock()
                defer { lock.unlock() }
                return _calledDesktopState
            }

            func markPausedOnDesktopState() {
                lock.lock()
                defer { lock.unlock() }
                _calledDesktopState = true
                _paused = true
            }
        }

        struct PausedFallbackUpstream: UpstreamCaller {
            let state: FallbackProbeState
            func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
                if name == "get_desktop_state" {
                    state.markPausedOnDesktopState()
                    throw UpstreamError.paused
                }
                return .object(["structuredContent": .object(["displays": .array([])])])
            }
        }

        let state = FallbackProbeState()
        let res = await DisplayCaptureService.execute(
            arguments: .object([:]),
            upstream: PausedFallbackUpstream(state: state),
            isAborted: { state.paused ? .paused : nil },
            screenCaptureGrantedOverride: false
        )
        #expect(state.calledDesktopState == true)
        #expect(res["isError"]?.boolValue == true)
        #expect(res["structuredContent"]?["code"]?.stringValue == "bridge_paused")
    }

    @Test("上流が stdin を読み取らない状態でも sendNotification は書き込み完了までバックプレッシャーが効き緊急停止で即座に解除される")
    func sendNotificationAppliesBackpressureAndUnblocksOnPause() async throws {
        // stdin を読まない /bin/sleep を起動し、パイプバッファ (約64KB) を超える通知を連続送信しても無制限キュー化しないことを確認
        let upstream = UpstreamProcessSession(executablePath: "/bin/sleep", arguments: ["20"])
        let chunk = String(repeating: "x", count: 256 * 1024)
        let payload: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/progress"),
            "params": .object(["blob": .string(chunk)]),
        ])

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func increment() {
                lock.lock()
                value += 1
                lock.unlock()
            }
            var count: Int {
                lock.lock()
                defer { lock.unlock() }
                return value
            }
        }
        let sentCount = Counter()
        let secondOutcome = Counter()

        // 1件目（256KB）はパイプバッファ溢れで sendNotification 自体が書き込み完了待ちで停止し、
        // 50件をキューに溜め込むことなく途中で止まることを検証する
        let loopTask = Task { () -> Error? in
            do {
                for _ in 0..<50 {
                    try await upstream.sendNotification(payload)
                    sentCount.increment()
                }
                return nil
            } catch {
                return error
            }
        }

        // 並行する2本目の通知も writeGate で待機しつつ Actor を塞がないことを確認する
        try await Task.sleep(for: .milliseconds(150))
        let prePauseCount = sentCount.count
        #expect(prePauseCount < 2, "上流停滞中に256KB通知が2件以上無制限にエンキューされてはならない (actual=\(prePauseCount))")

        let secondTask = Task { () -> Error? in
            do {
                try await upstream.sendNotification(payload)
                return nil
            } catch {
                secondOutcome.increment()
                return error
            }
        }

        try await Task.sleep(for: .milliseconds(80))
        // Actor が書き込み待機でブロックされていればここで abortImmediatelyForPause しても即時応答しないが、
        // nonisolated 停止＋writeGate により即座に pipe 閉鎖・待機タスク解放が行われる
        let pauseStart = ContinuousClock.now
        upstream.abortImmediatelyForPause()

        let loopErr = await loopTask.value
        let secondErr = await secondTask.value
        let elapsed = ContinuousClock.now - pauseStart

        #expect(elapsed < .seconds(2))
        if case .paused = loopErr as? UpstreamError {
            // expected
        } else {
            Issue.record("loopTask should fail with UpstreamError.paused, got: \(String(describing: loopErr))")
        }
        if case .paused = secondErr as? UpstreamError {
            // expected
        } else {
            Issue.record("secondTask should fail with UpstreamError.paused, got: \(String(describing: secondErr))")
        }
        #expect(secondOutcome.count == 1)

        await upstream.close()
    }

    @Test("writeGate 待機中の旧世代リクエストは緊急停止後の再起動プロセスへ漏洩しない")
    func writeGateWaitersDoNotLeakAcrossPauseAndRestart() async throws {
        // 1世代目は stdin を読まずに待機する /bin/sleep にして writeGate を詰まらせる
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-leak-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let logFile = tempDir.appendingPathComponent("gen2_stdin.log")
        let scriptPath = tempDir.appendingPathComponent("upstream.sh").path
        let markerFile = tempDir.appendingPathComponent("use_gen2").path
        let script = """
        #!/bin/sh
        if [ ! -f "\(markerFile)" ]; then
          exec /bin/sleep 20
        else
          while IFS= read -r line; do
            printf '%s\n' "$line" >> "\(logFile.path)"
            id=$(/usr/bin/python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(json.dumps(d.get("id")))' "$line" 2>/dev/null || echo 'null')
            method=$(/usr/bin/python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("method",""))' "$line" 2>/dev/null || echo '')
            if [ "$id" != "null" ]; then
              if [ "$method" = "initialize" ]; then
                printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}\n' "$id"
              else
                printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}\n' "$id"
              fi
            fi
          done
        fi
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
            var get: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let paused = PauseFlag()
        let upstream = UpstreamProcessSession(
            executablePath: scriptPath,
            arguments: [],
            isPausedChecker: { paused.get }
        )

        // 先頭は writeGate を握ったまま pipe が詰まる大きさの通知にする
        let bigBlob = String(repeating: "a", count: 256 * 1024)
        let blockerTask = Task { () -> Error? in
            do {
                try await upstream.sendNotification(.object([
                    "jsonrpc": .string("2.0"),
                    "method": .string("notifications/progress"),
                    "params": .object(["blob": .string(bigBlob)]),
                ]))
                return nil
            } catch {
                return error
            }
        }
        try await Task.sleep(for: .milliseconds(120))

        // writeGate 待ちになる旧世代 tools/call 要求を10件積む
        var queuedTasks: [Task<Error?, Never>] = []
        for idx in 1...10 {
            queuedTasks.append(Task {
                do {
                    _ = try await upstream.forwardRequest(.object([
                        "jsonrpc": .string("2.0"),
                        "id": .int(Int64(100 + idx)),
                        "method": .string("tools/call"),
                        "params": .object(["name": .string("old_gen_leaked_\(idx)"), "arguments": .object([:])]),
                    ]))
                    return nil
                } catch {
                    return error
                }
            })
        }
        try await Task.sleep(for: .milliseconds(80))

        // 次世代用マーカーを立てて緊急停止 → 即座に再開＆新プロセスを起動させる
        FileManager.default.createFile(atPath: markerFile, contents: Data())
        paused.set(true)
        upstream.abortImmediatelyForPause()
        try await Task.sleep(for: .milliseconds(40))
        paused.set(false)

        // 新世代プロセスへ正規の tools/list を1本送る
        let freshResp = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(999),
            "method": .string("tools/list"),
        ]))
        #expect(freshResp["id"]?.intValue == 999)

        _ = await blockerTask.value
        for task in queuedTasks {
            let err = await task.value
            if case .paused = err as? UpstreamError {
                // expected
            } else {
                Issue.record("Stale queued request should fail with .paused, got: \(String(describing: err))")
            }
        }

        let gen2Input = (try? String(contentsOf: logFile, encoding: .utf8)) ?? ""
        #expect(!gen2Input.contains("old_gen_leaked_"), "旧世代の待機リクエストが新世代上流へ送信されてはならない: \(gen2Input)")

        await upstream.close()
    }

    @Test("一時停止中にクライアント接続しても notifications/initialized が上流へ届き再開後に not_initialized にならない")
    func initializedNotificationPreservedWhilePaused() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p2-init-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let stateFile = tempDir.appendingPathComponent("initialized.flag").path
        let scriptPath = tempDir.appendingPathComponent("init_strict_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, os
        initialized = False
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "notifications/initialized":
                initialized = True
                with open("\(stateFile)", "w") as f:
                    f.write("ok")
            elif method == "tools/call" and mid is not None:
                if not initialized:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "structuredContent": {"code": "not_initialized"}}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ready"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = true
            func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
            var get: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let paused = PauseFlag()
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isPausedChecker: { paused.get }
        )

        // 一時停止中のまま initialize → notifications/initialized を受信
        let initResp = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        #expect(initResp["result"] != nil)

        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        // 再開後のツール呼び出しが not_initialized にならず成功すること
        paused.set(false)
        let callResp = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("tools/call"),
            "params": .object(["name": .string("get_desktop_state"), "arguments": .object([:])]),
        ]))
        #expect(callResp["result"]?["structuredContent"]?["code"]?.stringValue != "not_initialized")
        #expect(callResp["result"]?["content"]?.arrayValue?.first?["text"]?.stringValue == "ready")

        await upstream.close()
    }

    @Test("detectExternalDaemonProxy は cua-driver mcp と --direct・--socket を正しく識別する")
    func detectExternalDaemonProxyTests() {
        let p1 = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: "/usr/local/bin/cua-driver",
            arguments: ["mcp"]
        )
        #expect(p1.isProxy == true)
        #expect(p1.socketPath == nil)

        let p2 = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: "/Applications/CuaDriver.app/Contents/MacOS/cua-driver",
            arguments: ["mcp", "--socket", "/tmp/cua-test.sock"]
        )
        #expect(p2.isProxy == true)
        #expect(p2.socketPath == "/tmp/cua-test.sock")

        let p3 = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: "cua-driver",
            arguments: ["mcp", "--socket=/tmp/cua-eq.sock"]
        )
        #expect(p3.isProxy == true)
        #expect(p3.socketPath == "/tmp/cua-eq.sock")

        let pDirect = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: "/usr/local/bin/cua-driver",
            arguments: ["mcp", "--direct"]
        )
        #expect(pDirect.isProxy == false)
        #expect(pDirect.socketPath == nil)

        let pOther = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: "/usr/bin/python3",
            arguments: ["mcp"]
        )
        #expect(pOther.isProxy == false)
        #expect(pOther.socketPath == nil)
    }

    @Test("プロキシ構成でツール実行中に緊急停止すると daemonPauseHandler の成否に応じて bridge_paused / bridge_paused_unconfirmed を返しアイドル時は呼ばない")
    func proxyDaemonPausePropagationAndConfirmation() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-daemon-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let scriptPath = tempDir.appendingPathComponent("slow_proxy_tool.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/list" and mid is not None:
                time.sleep(0.3)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": []}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                time.sleep(3.0)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": []}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func inc() { lock.lock(); value += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return value }
        }

        // 1) confirmed = true -> bridge_paused (stop_confirmed: true) & audit outcome=blocked
        do {
            let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy1.json"))
            let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit1.jsonl"))
            let calls = Counter()
            let upstream = UpstreamProcessSession(
                executablePath: "/usr/bin/python3",
                arguments: [scriptPath],
                isExternalDaemonProxyOverride: true,
                daemonPauseHandler: { _, _ in
                    calls.inc()
                    return (true, "daemon stopped (pid=12345)")
                }
            )
            let mux = BridgeMultiplexer(
                upstream: upstream,
                transport: "http",
                initialClientKey: "http:shared-token",
                initialClientName: "tester",
                accessControl: ac,
                auditLog: audit
            )
            _ = await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            let toolTask = Task {
                await mux.handleMessage(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("type_text"), "arguments": .object([:])]),
                ]))
            }
            try await Task.sleep(for: .milliseconds(120))
            try ac.setGlobalExecutionMode(.paused)
            mux.abortInFlightIfPaused()
            let res = await toolTask.value
            #expect(calls.count == 1)
            #expect(res?["result"]?["isError"]?.boolValue == true)
            #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
            #expect(res?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == true)
            let entries = audit.recentEntries(limit: 10)
            #expect(entries.contains { $0.toolName == "type_text" && $0.outcome == "blocked" && $0.detail == "bridge_paused" })
            await upstream.close()
        }

        // 2) confirmed = false -> bridge_paused_unconfirmed (stop_confirmed: false) & audit outcome=error
        do {
            let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy2.json"))
            let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit2.jsonl"))
            let calls = Counter()
            let upstream = UpstreamProcessSession(
                executablePath: "/usr/bin/python3",
                arguments: [scriptPath],
                isExternalDaemonProxyOverride: true,
                daemonPauseHandler: { _, _ in
                    calls.inc()
                    return (false, "daemon pid 99999 still running after cua-driver stop")
                }
            )
            let mux = BridgeMultiplexer(
                upstream: upstream,
                transport: "http",
                initialClientKey: "http:shared-token",
                initialClientName: "tester",
                accessControl: ac,
                auditLog: audit
            )
            _ = await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            let toolTask = Task {
                await mux.handleMessage(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("type_text"), "arguments": .object([:])]),
                ]))
            }
            try await Task.sleep(for: .milliseconds(120))
            try ac.setGlobalExecutionMode(.paused)
            mux.abortInFlightIfPaused()
            let res = await toolTask.value
            #expect(calls.count == 1)
            #expect(res?["result"]?["isError"]?.boolValue == true)
            #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused_unconfirmed")
            #expect(res?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == false)
            #expect(res?["result"]?["structuredContent"]?["detail"]?.stringValue == "daemon pid 99999 still running after cua-driver stop")
            let entries = audit.recentEntries(limit: 10)
            #expect(entries.contains {
                $0.toolName == "type_text"
                    && $0.outcome == "error"
                    && ($0.detail?.contains("bridge_paused_unconfirmed") == true)
            })
            await upstream.close()
        }

        // 3) アイドル時・メタデータ取得時は daemonPauseHandler を誤発火しない
        do {
            let calls = Counter()
            let upstream = UpstreamProcessSession(
                executablePath: "/usr/bin/python3",
                arguments: [scriptPath],
                isExternalDaemonProxyOverride: true,
                daemonPauseHandler: { _, _ in
                    calls.inc()
                    return (true, "unexpected")
                }
            )
            _ = try await upstream.forwardRequest(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            upstream.abortImmediatelyForPause()
            try await Task.sleep(for: .milliseconds(120))
            #expect(calls.count == 0)
            await upstream.close()
        }
    }

    @Test("Pause 中に tools/list を受けた透過再初期化でも notifications/initialized を送信しツール一覧と再開後呼び出しが成功する")
    func reinitializeSendsInitializedNotificationWhilePaused() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p2-reinit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let scriptPath = tempDir.appendingPathComponent("strict_reinit_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys
        init_seen = False
        initialized = False
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                init_seen = True
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "notifications/initialized":
                if init_seen:
                    initialized = True
            elif method == "tools/list" and mid is not None:
                if not initialized:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "not_initialized"}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "get_desktop_state"}]}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                if not initialized:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "structuredContent": {"code": "not_initialized"}}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "reinit-ok"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
            var get: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let paused = PauseFlag()
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isPausedChecker: { paused.get }
        )

        // 1. 通常状態で initialize + notifications/initialized
        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        // 2. Pause で上流プロセスを終了したあと、Pause 中のまま tools/list を送信（透過再初期化が走る）
        paused.set(true)
        upstream.abortImmediatelyForPause()
        let listResp = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("tools/list"),
        ]))
        #expect(listResp["error"] == nil)
        #expect(listResp["result"]?["tools"]?.arrayValue?.first?["name"]?.stringValue == "get_desktop_state")

        // 3. 再開後のツール呼び出しでも initialized が引き継がれて成功する
        paused.set(false)
        let callResp = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object(["name": .string("get_desktop_state"), "arguments": .object([:])]),
        ]))
        #expect(callResp["result"]?["content"]?.arrayValue?.first?["text"]?.stringValue == "reinit-ok")

        await upstream.close()
    }

    @Test("SIGTERM を無視してハングする補助コマンドでも defaultDaemonPauseHandler はクラッシュや無期限ブロックを起こさず停止未確認を返す")
    func defaultDaemonPauseHandlerDoesNotCrashOnSigtermIgnoringStatus() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-sigterm-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mockCmdPath = tempDir.appendingPathComponent("cua-driver").path
        let script = """
        #!/bin/sh
        if [ "$1" = "revoke" ]; then
          exit 0
        fi
        if [ "$1" = "status" ]; then
          trap '' TERM
          exec /bin/sleep 10
        fi
        exit 1
        """
        try script.write(toFile: mockCmdPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockCmdPath)

        let startedAt = ContinuousClock.now
        let outcome = await Task.detached {
            UpstreamProcessSession.defaultDaemonPauseHandler(executablePath: mockCmdPath, socketPath: nil)
        }.value
        let elapsed = ContinuousClock.now - startedAt

        #expect(outcome.confirmed == false)
        #expect(outcome.detail.contains("timed out"))
        #expect(elapsed < .seconds(5))
    }

    @Test("id を省略した tools/call や cua/driver/v1/exchange は上流へ転送されず監査ログに missing_request_id としてブロック記録される")
    func missingIdToolInvocationIsBlockedAndAudited() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-noid-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let logFile = tempDir.appendingPathComponent("upstream_seen.log")
        let scriptPath = tempDir.appendingPathComponent("mock_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            with open("\(logFile.path)", "a") as f:
                f.write(line + "\\n")
            msg = json.loads(line)
            if "id" in msg and msg.get("method") == "initialize":
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy.json"))
        try ac.setClientRule(
            clientKey: "http:ro-client",
            transport: "http",
            displayName: "ro-tester",
            decision: .readOnly
        )
        let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit.jsonl"))
        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptPath])
        let mux = BridgeMultiplexer(
            upstream: upstream,
            transport: "http",
            initialClientKey: "http:ro-client",
            initialClientName: "ro-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))

        // 1) id 省略の tools/call (set_config) は破棄され nil を返し上流へ送られない
        let noIdToolCall = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("tools/call"),
            "params": .object(["name": .string("set_config"), "arguments": .object(["x": .bool(true)])]),
        ]))
        #expect(noIdToolCall == nil)

        // 2) id 省略の cua/driver/v1/exchange (click) も破棄され nil を返し上流へ送られない
        let noIdEnvelope = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("cua/driver/v1/exchange"),
            "params": .object([
                "envelope": .object([
                    "tool": .string("click"),
                    "arguments": .object(["x": .int(10), "y": .int(20)]),
                ])
            ]),
        ]))
        #expect(noIdEnvelope == nil)

        // 3) 正規の notifications/initialized は通常通り上流へ届く
        let validNotif = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))
        #expect(validNotif == nil)

        try await Task.sleep(for: .milliseconds(80))
        let seen = (try? String(contentsOf: logFile, encoding: .utf8)) ?? ""
        #expect(!seen.contains("tools/call"))
        #expect(!seen.contains("set_config"))
        #expect(!seen.contains("cua/driver/v1/exchange"))
        #expect(!seen.contains("click"))
        #expect(seen.contains("notifications/initialized"))

        let entries = audit.recentEntries(limit: 10)
        #expect(entries.contains { $0.toolName == "set_config" && $0.outcome == "blocked" && $0.detail == "missing_request_id" })
        #expect(entries.contains { $0.toolName == "click" && $0.outcome == "blocked" && $0.detail == "missing_request_id" })

        await upstream.close()
    }

    @Test("プロキシ構成でも個別セッション切断 (cancelInFlight) は共有デーモン停止ハンドラを呼ばず対象要求のみ session_disconnected で終了する")
    func singleSessionDisconnectDoesNotTriggerSharedDaemonStop() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-disc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let scriptPath = tempDir.appendingPathComponent("slow_tool.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                time.sleep(5.0)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": []}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func inc() { lock.lock(); value += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return value }
        }

        let daemonStopCalls = Counter()
        let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit.jsonl"))
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isExternalDaemonProxyOverride: true,
            daemonPauseHandler: { _, _ in
                daemonStopCalls.inc()
                return (true, "should-not-run")
            }
        )
        let mux = BridgeMultiplexer(
            upstream: upstream,
            transport: "http",
            initialClientKey: "http:shared-token",
            initialClientName: "disconnect-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))

        let toolTask = Task {
            await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object(["name": .string("sleep_tool"), "arguments": .object([:])]),
            ]))
        }
        try await Task.sleep(for: .milliseconds(150))

        // 通常稼働のまま個別切断だけを発行しても共有デーモン停止ハンドラは一度も呼ばれない
        mux.cancelInFlight()
        let res = await toolTask.value
        try await Task.sleep(for: .milliseconds(100))

        #expect(daemonStopCalls.count == 0)
        #expect(res?["result"]?["isError"]?.boolValue == true)
        #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "session_disconnected")

        let entries = audit.recentEntries(limit: 10)
        #expect(entries.contains { $0.toolName == "sleep_tool" && $0.outcome == "blocked" && $0.detail == "session_disconnected" })
    }

    @Test("非プロキシ構成で SIGTERM を無視する上流でも緊急停止時は SIGKILL で停止確認してから bridge_paused を返し未確認時は bridge_paused_unconfirmed を返す")
    func directChildPauseConfirmsTerminationAndForcesSigkillWhenNeeded() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-direct-sigkill-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let startedMarkerPath = tempDir.appendingPathComponent("started.marker").path
        let markerPath = tempDir.appendingPathComponent("late_write.marker").path
        let scriptPath = tempDir.appendingPathComponent("sigterm_ignoring_tool.py").path
        let script = """
        #!/usr/bin/env python3
        import json, signal, sys, time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                with open("\(startedMarkerPath)", "w") as f:
                    f.write("started")
                time.sleep(1.2)
                with open("\(markerPath)", "w") as f:
                    f.write("leaked")
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": []}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        // 1) 既定の confirmDirectChildTermination が SIGKILL で確実に停止し、late_write.marker が作られない
        do {
            let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy1.json"))
            let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit1.jsonl"))
            let upstream = UpstreamProcessSession(
                executablePath: "/usr/bin/python3",
                arguments: [scriptPath],
                isExternalDaemonProxyOverride: false
            )
            let mux = BridgeMultiplexer(
                upstream: upstream,
                transport: "http",
                initialClientKey: "http:shared-token",
                initialClientName: "direct-tester",
                accessControl: ac,
                auditLog: audit
            )
            _ = await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            let toolTask = Task {
                await mux.handleMessage(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("ignored_term_write"), "arguments": .object([:])]),
                ]))
            }
            for _ in 0..<40 where !FileManager.default.fileExists(atPath: startedMarkerPath) {
                try await Task.sleep(for: .milliseconds(25))
            }
            #expect(FileManager.default.fileExists(atPath: startedMarkerPath))
            try ac.setGlobalExecutionMode(.paused)
            mux.abortInFlightIfPaused()
            let res = await toolTask.value
            #expect(res?["result"]?["isError"]?.boolValue == true)
            #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused")
            #expect(res?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == true)

            // マーカー書き込み予定時刻を過ぎてもファイルが生成されていないこと
            try await Task.sleep(for: .milliseconds(1300))
            #expect(!FileManager.default.fileExists(atPath: markerPath))
            await upstream.close()
        }

        // 2) directChildStopHandler が停止未確認 (false) を返した場合は bridge_paused_unconfirmed を返す
        do {
            let ac = AccessControlService(policyFileURL: tempDir.appendingPathComponent("policy2.json"))
            let audit = AuditLogStore(logFileURL: tempDir.appendingPathComponent("audit2.jsonl"))
            let upstream = UpstreamProcessSession(
                executablePath: "/usr/bin/python3",
                arguments: [scriptPath],
                isExternalDaemonProxyOverride: false,
                directChildStopHandler: { proc in
                    if let pid = proc?.processIdentifier, pid > 0 {
                        _ = Darwin.kill(pid, SIGKILL)
                    }
                    return (false, "child still alive")
                }
            )
            let mux = BridgeMultiplexer(
                upstream: upstream,
                transport: "http",
                initialClientKey: "http:shared-token",
                initialClientName: "direct-unconfirmed",
                accessControl: ac,
                auditLog: audit
            )
            _ = await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            let toolTask = Task {
                await mux.handleMessage(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("unconfirmed_child"), "arguments": .object([:])]),
                ]))
            }
            try await Task.sleep(for: .milliseconds(120))
            try ac.setGlobalExecutionMode(.paused)
            mux.abortInFlightIfPaused()
            let res = await toolTask.value
            #expect(res?["result"]?["isError"]?.boolValue == true)
            #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_paused_unconfirmed")
            #expect(res?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == false)
            #expect(res?["result"]?["structuredContent"]?["detail"]?.stringValue == "child still alive")
            await upstream.close()
        }
    }

    @Test("共有デーモン停止に巻き込まれてアイドル接続の上流プロセスが予期せず終了しても次回要求で再初期化される")
    func idleConnectionReinitializesAfterExternalUpstreamTermination() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("cua-p1-idle-reinit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let pidFile = tempDir.appendingPathComponent("child_pids.txt").path
        let scriptPath = tempDir.appendingPathComponent("strict_idle_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, os, sys
        with open("\(pidFile)", "a") as f:
            f.write(f"{os.getpid()}\\n")
        init_seen = False
        initialized = False
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                init_seen = True
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "notifications/initialized":
                if init_seen:
                    initialized = True
            elif method == "tools/call" and mid is not None:
                if not initialized:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "structuredContent": {"code": "not_initialized"}}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "recovered-ok"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath]
        )

        // 1. 初期化＋通知を完了し、通常ツールが動くことを確認する
        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let firstPIDText = try String(contentsOfFile: pidFile, encoding: .utf8)
            .split(separator: "\n")
            .last
            .map(String.init)
        let firstPID = try #require(firstPIDText.flatMap(Int32.init))

        // 2. 共有デーモン停止に巻き込まれてアイドル上流子プロセスが外部終了（EOF）した状況を再現する
        _ = Darwin.kill(firstPID, SIGKILL)
        try await Task.sleep(for: .milliseconds(150))

        // 3. 復帰後にツール呼び出しを送ると新プロセスが起動され initialize + notifications/initialized が再送されて成功する
        let recovered = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("tools/call"),
            "params": .object(["name": .string("get_desktop_state"), "arguments": .object([:])]),
        ]))
        #expect(recovered["result"]?["structuredContent"]?["code"]?.stringValue != "not_initialized")
        #expect(recovered["result"]?["content"]?.arrayValue?.first?["text"]?.stringValue == "recovered-ok")

        await upstream.close()
    }

    @Test("HTTP 層で 403 早期拒否したツール呼び出しも AuditLogStore に blocked として記録される")
    func httpLayerEarlyForbiddenToolCallsAreAudited() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let mockScript = try makeMockUpstreamScript(in: dir)
        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))

        let deniedIssued = try ac.issueClientToken(label: "denied-http-client", decision: .deny)
        let allowedIssued = try ac.issueClientToken(label: "allowed-http-client", decision: .allow)

        let server = HTTPBridgeServer(
            host: "127.0.0.1",
            port: 0,
            bearerToken: "shared-secret-token",
            cuaBin: "/usr/bin/python3",
            cuaArgs: [mockScript.path],
            accessControl: ac,
            auditLog: audit
        )
        try server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "http://127.0.0.1:\(server.boundPort)/mcp")!

        // 1) ワンショット接続 (sessionHeader なし) の deny クライアントからの tools/call -> 403 + audit 記録
        var oneShotReq = URLRequest(url: url)
        oneShotReq.httpMethod = "POST"
        oneShotReq.setValue("Bearer \(deniedIssued.token)", forHTTPHeaderField: "Authorization")
        oneShotReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        oneShotReq.httpBody = try JSONValue.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("tools/call"),
            "params": .object(["name": .string("click"), "arguments": .object([:])]),
        ]).serializedData()
        let (_, oneShotResp) = try await URLSession.shared.data(for: oneShotReq)
        #expect((oneShotResp as? HTTPURLResponse)?.statusCode == 403)

        // 2) 許可クライアントでセッション作成 → 管理者切断後に既存セッションで tools/call -> 403 + audit 記録
        var initReq = URLRequest(url: url)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(allowedIssued.token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        initReq.httpBody = try JSONValue.object([
            "jsonrpc": .string("2.0"),
            "id": .int(2),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2025-11-25")]),
        ]).serializedData()
        let (_, initResp) = try await URLSession.shared.data(for: initReq)
        let initHTTP = try #require(initResp as? HTTPURLResponse)
        #expect(initHTTP.statusCode == 200)
        let sid = try #require(initHTTP.value(forHTTPHeaderField: "Mcp-Session-Id"))

        try ac.requestSessionDisconnect(sessionID: "http-\(sid)")

        var discReq = URLRequest(url: url)
        discReq.httpMethod = "POST"
        discReq.setValue("Bearer \(allowedIssued.token)", forHTTPHeaderField: "Authorization")
        discReq.setValue(sid, forHTTPHeaderField: "Mcp-Session-Id")
        discReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        discReq.httpBody = try JSONValue.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object(["name": .string("type_text"), "arguments": .object([:])]),
        ]).serializedData()
        let (_, discResp) = try await URLSession.shared.data(for: discReq)
        #expect((discResp as? HTTPURLResponse)?.statusCode == 403)

        let logs = audit.recentEntries(limit: 20)
        let deniedKey = deniedIssued.record.clientKey
        let allowedKey = allowedIssued.record.clientKey
        let hasDeniedAudit = logs.contains {
            $0.clientKey == deniedKey && $0.toolName == "click" && $0.outcome == "blocked" && $0.detail == "client_blocked"
        }
        let hasDiscAudit = logs.contains {
            $0.clientKey == allowedKey && $0.toolName == "type_text" && $0.outcome == "blocked" && $0.detail == "session_disconnected"
        }
        #expect(hasDeniedAudit)
        #expect(hasDiscAudit)
    }

    @Test("旧世代の上流プロセスが遅延 EOF を残して終了したあとに新世代が起動しても旧待機要求は永久待機せず .closed で完了する")
    func delayedEOFOldGenerationRequestResolvesAfterNewGenerationStarts() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let gen1StartedMarker = dir.appendingPathComponent("gen1_started.flag").path
        let scriptPath = dir.appendingPathComponent("delayed_eof_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, os, subprocess, sys
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                name = msg.get("params", {}).get("name", "")
                if name == "crash_with_delayed_eof":
                    with open("\(gen1StartedMarker)", "w") as f:
                        f.write("started")
                    # stdout FD を引き継いだ子を残して親だけ即終了し、旧世代の EOF を遅らせる
                    subprocess.Popen(["/bin/sleep", "0.8"], close_fds=False)
                    os._exit(0)
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "gen2-ok"}]}}) + "\\n")
                    sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptPath])

        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let oldReqStartedAt = ContinuousClock.now
        let oldTask = Task { () -> Error? in
            do {
                _ = try await upstream.callTool(name: "crash_with_delayed_eof", arguments: .object([:]))
                return nil
            } catch {
                return error
            }
        }

        // 旧世代がクラッシュ（子プロセスのみ stdout を 0.8s 保持）するのを待ってから新世代要求を送る
        for _ in 0..<40 where !FileManager.default.fileExists(atPath: gen1StartedMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: gen1StartedMarker))
        try await Task.sleep(for: .milliseconds(80))

        // 先に新世代が起動して成功する状況を作る
        let newRes = try await upstream.callTool(name: "healthy_after_crash", arguments: .object([:]))
        #expect(newRes["content"]?.arrayValue?.first?["text"]?.stringValue == "gen2-ok")

        let oldErr = await oldTask.value
        let elapsed = ContinuousClock.now - oldReqStartedAt
        #expect(elapsed < .seconds(2))
        if case .closed = oldErr as? UpstreamError {
            // expected
        } else {
            Issue.record("oldTask should resolve with UpstreamError.closed, got: \(String(describing: oldErr))")
        }

        await upstream.close()
    }

    @Test("Pause 後に即座に再開して新要求を送ってもデーモン停止確認の完了を待ってから再起動・実行する")
    func resumeWaitsForPendingDaemonStopConfirmationBeforeRestart() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let eventsLogPath = dir.appendingPathComponent("events.log").path
        let firstCallStartedMarker = dir.appendingPathComponent("first_call_started.flag").path
        let scriptPath = dir.appendingPathComponent("order_check_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        def log_event(ev):
            with open("\(eventsLogPath)", "a") as f:
                f.write(ev + "\\n")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                log_event("py_init")
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                name = msg.get("params", {}).get("name", "")
                log_event(f"py_tool:{name}")
                if name == "first_slow":
                    with open("\(firstCallStartedMarker)", "w") as f:
                        f.write("started")
                    time.sleep(5.0)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": name}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
            var get: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let paused = PauseFlag()
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isPausedChecker: { paused.get },
            isExternalDaemonProxyOverride: true,
            daemonPauseHandler: { _, _ in
                Thread.sleep(forTimeInterval: 0.28)
                if let data = "daemon_stop_finished\n".data(using: .utf8) {
                    if let h = try? FileHandle(forWritingTo: URL(fileURLWithPath: eventsLogPath)) {
                        _ = try? h.seekToEnd()
                        try? h.write(contentsOf: data)
                        try? h.close()
                    } else {
                        try? data.write(to: URL(fileURLWithPath: eventsLogPath))
                    }
                }
                return (true, "daemon stopped")
            }
        )

        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let firstTask = Task { () -> Error? in
            do {
                _ = try await upstream.forwardRequest(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("first_slow"), "arguments": .object([:])]),
                ]))
                return nil
            } catch {
                return error
            }
        }

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: firstCallStartedMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: firstCallStartedMarker))

        // Pause 発動後、daemonPauseHandler が完了する (280ms) 前、わずか 40ms で通常復帰＆新要求を送る
        paused.set(true)
        upstream.abortImmediatelyForPause()
        try await Task.sleep(for: .milliseconds(40))
        paused.set(false)

        let secondRes = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object(["name": .string("second_after_resume"), "arguments": .object([:])]),
        ]))
        #expect(secondRes["result"]?["content"]?.arrayValue?.first?["text"]?.stringValue == "second_after_resume")

        let firstErr = await firstTask.value
        if case .paused = firstErr as? UpstreamError {
            // expected
        } else {
            Issue.record("firstTask should fail with .paused, got: \(String(describing: firstErr))")
        }

        let lines = (try String(contentsOfFile: eventsLogPath, encoding: .utf8))
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map(String.init)
        let stopIdx = try #require(lines.firstIndex(of: "daemon_stop_finished"))
        let secondInitIdx = try #require(lines.lastIndex(of: "py_init"))
        let secondCallIdx = try #require(lines.firstIndex(of: "py_tool:second_after_resume"))
        #expect(stopIdx < secondInitIdx, "停止確認完了前に新世代が起動してはならない: \(lines)")
        #expect(secondInitIdx < secondCallIdx, "新世代の再初期化後にツール実行されるべき: \(lines)")

        await upstream.close()
    }

    @Test("detectExternalDaemonProxy は実体 cua-driver への別名シンボリックリンクでもプロキシと判定する")
    func detectExternalDaemonProxyResolvesSymlinks() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let targetBin = dir.appendingPathComponent("cua-driver")
        FileManager.default.createFile(atPath: targetBin.path, contents: Data("#!/bin/sh\nexit 0\n".utf8))
        let aliasLink = dir.appendingPathComponent("driver-alias")
        try FileManager.default.createSymbolicLink(atPath: aliasLink.path, withDestinationPath: targetBin.path)

        let detected = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: aliasLink.path,
            arguments: ["mcp", "--socket", "/tmp/sym.sock"]
        )
        #expect(detected.isProxy == true)
        #expect(detected.socketPath == "/tmp/sym.sock")

        let directDetected = UpstreamProcessSession.detectExternalDaemonProxy(
            executablePath: aliasLink.path,
            arguments: ["mcp", "--direct"]
        )
        #expect(directDetected.isProxy == false)
    }

    @Test("Pause 時に旧世代の子孫プロセスが stdout を保持して残っても新世代の再開・ツール実行は旧 stdout EOF を待たずに即座に完了する")
    func orphanedDescendantHoldingStdoutDoesNotBlockNewGenerationAfterPause() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let holderStarted = dir.appendingPathComponent("holder_started.flag").path
        let scriptPath = dir.appendingPathComponent("stdout_leaking_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, subprocess, sys, time
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                name = msg.get("params", {}).get("name", "")
                if name == "spawn_stdout_holder":
                    # start_new_session=True で親への SIGTERM を避けつつ stdout FD だけ 4 秒保持する孫プロセス
                    subprocess.Popen(["/bin/sleep", "4"], close_fds=False, start_new_session=True)
                    with open("\(holderStarted)", "w") as f:
                        f.write("started")
                    time.sleep(5.0)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": name}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set(_ v: Bool) { lock.lock(); value = v; lock.unlock() }
            var get: Bool { lock.lock(); defer { lock.unlock() }; return value }
        }
        let paused = PauseFlag()
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isPausedChecker: { paused.get }
        )

        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let oldTask = Task { () -> Error? in
            do {
                _ = try await upstream.callTool(name: "spawn_stdout_holder", arguments: .object([:]))
                return nil
            } catch {
                return error
            }
        }
        for _ in 0..<40 where !FileManager.default.fileExists(atPath: holderStarted) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: holderStarted))

        paused.set(true)
        upstream.abortImmediatelyForPause()
        _ = await oldTask.value

        paused.set(false)
        let resumeStart = ContinuousClock.now
        let freshRes = try await upstream.callTool(name: "fast_after_resume", arguments: .object([:]))
        let resumeElapsed = ContinuousClock.now - resumeStart

        #expect(freshRes["content"]?.arrayValue?.first?["text"]?.stringValue == "fast_after_resume")
        #expect(resumeElapsed < .seconds(2), "4 秒 stdout 保持する旧孫プロセスに新世代が引きずられてはならない (elapsed=\(resumeElapsed))")

        await upstream.close()
    }

    @Test("個別切断でも SIGTERM を無視する直接子プロセスは SIGKILL で確実に終了確認してから session_disconnected を返し後続書込みを防ぐ")
    func singleSessionDisconnectConfirmsDirectChildTerminationEvenWhenSigtermIgnored() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let startedMarker = dir.appendingPathComponent("disconnect_started.flag").path
        let leakedMarker = dir.appendingPathComponent("disconnect_leaked.marker").path
        let scriptPath = dir.appendingPathComponent("sigterm_ignoring_disconnect.py").path
        let script = """
        #!/usr/bin/env python3
        import json, signal, sys, time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                with open("\(startedMarker)", "w") as f:
                    f.write("started")
                time.sleep(0.5)
                with open("\(leakedMarker)", "w") as f:
                    f.write("leaked")
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": []}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class Counter: @unchecked Sendable {
            private let lock = NSLock()
            private var value = 0
            func inc() { lock.lock(); value += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return value }
        }
        let sharedDaemonCalls = Counter()
        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath],
            isExternalDaemonProxyOverride: true,
            daemonPauseHandler: { _, _ in
                sharedDaemonCalls.inc()
                return (true, "should-not-run")
            }
        )
        let mux = BridgeMultiplexer(
            upstream: upstream,
            transport: "http",
            initialClientKey: "http:shared-token",
            initialClientName: "disconnect-sigkill-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))

        let callTask = Task {
            await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object(["name": .string("ignored_term_on_disconnect"), "arguments": .object([:])]),
            ]))
        }

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: startedMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: startedMarker))

        mux.cancelInFlight()
        await mux.close()
        let res = await callTask.value

        #expect(sharedDaemonCalls.count == 0)
        #expect(res?["result"]?["isError"]?.boolValue == true)
        #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "session_disconnected")

        // 切断完了後、元々書込み予定だった 0.5s を十分に過ぎても副作用ファイルが作られないこと
        try await Task.sleep(for: .milliseconds(700))
        #expect(!FileManager.default.fileExists(atPath: leakedMarker))
    }

    @Test("共有デーモンを共有する複数セッションで片方の停止確認中に別セッションが再開・新規実行されない")
    func sharedDaemonStopSynchronizesAcrossConcurrentSessions() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let eventsLogPath = dir.appendingPathComponent("shared_events.log").path
        let markerAPath = dir.appendingPathComponent("session_a_started.flag").path
        let scriptPath = dir.appendingPathComponent("shared_daemon_upstream.py").path
        let sharedSock = dir.appendingPathComponent("shared-daemon.sock").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        def log_ev(ev):
            with open("\(eventsLogPath)", "a") as f:
                f.write(ev + "\\n")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                log_ev("py_init")
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                name = msg.get("params", {}).get("name", "")
                log_ev(f"py_tool:{name}")
                if name == "slow_from_a":
                    with open("\(markerAPath)", "w") as f:
                        f.write("started")
                    time.sleep(5.0)
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": name}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        final class PauseState: @unchecked Sendable {
            private let lock = NSLock()
            private var paused = false
            private var handlerCount = 0
            func setPaused(_ v: Bool) { lock.lock(); paused = v; lock.unlock() }
            var isPaused: Bool { lock.lock(); defer { lock.unlock() }; return paused }
            func incHandler() { lock.lock(); handlerCount += 1; lock.unlock() }
            var count: Int { lock.lock(); defer { lock.unlock() }; return handlerCount }
        }
        let state = PauseState()
        let daemonKey = "test-shared-\(UUID().uuidString)"
        let handler: DaemonPauseHandler = { _, _ in
            state.incHandler()
            Thread.sleep(forTimeInterval: 0.28)
            if let data = "shared_daemon_stop_done\n".data(using: .utf8) {
                if let h = try? FileHandle(forWritingTo: URL(fileURLWithPath: eventsLogPath)) {
                    _ = try? h.seekToEnd()
                    try? h.write(contentsOf: data)
                    try? h.close()
                } else {
                    try? data.write(to: URL(fileURLWithPath: eventsLogPath))
                }
            }
            return (true, "shared daemon stopped")
        }

        let upstreamA = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath, "--socket", sharedSock],
            isPausedChecker: { state.isPaused },
            isExternalDaemonProxyOverride: true,
            daemonPauseHandler: handler,
            daemonKeyOverride: daemonKey
        )
        let upstreamB = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath, "--socket", sharedSock],
            isPausedChecker: { state.isPaused },
            isExternalDaemonProxyOverride: true,
            daemonPauseHandler: handler,
            daemonKeyOverride: daemonKey
        )

        for u in [upstreamA, upstreamB] {
            _ = try await u.forwardRequest(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(1),
                "method": .string("initialize"),
                "params": .object(["protocolVersion": .string("2024-11-05")]),
            ]))
            try await u.sendNotification(.object([
                "jsonrpc": .string("2.0"),
                "method": .string("notifications/initialized"),
            ]))
        }

        let taskA = Task { () -> Error? in
            do {
                _ = try await upstreamA.forwardRequest(.object([
                    "jsonrpc": .string("2.0"),
                    "id": .int(2),
                    "method": .string("tools/call"),
                    "params": .object(["name": .string("slow_from_a"), "arguments": .object([:])]),
                ]))
                return nil
            } catch {
                return error
            }
        }
        for _ in 0..<40 where !FileManager.default.fileExists(atPath: markerAPath) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: markerAPath))

        // Session A と B 双方で Pause を発動しつつ 40ms で通常復帰させ、別セッション B から新要求を送る
        state.setPaused(true)
        upstreamA.abortImmediatelyForPause()
        upstreamB.abortImmediatelyForPause()
        try await Task.sleep(for: .milliseconds(40))
        state.setPaused(false)

        let resB = try await upstreamB.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object(["name": .string("fresh_from_b"), "arguments": .object([:])]),
        ]))
        #expect(resB["result"]?["content"]?.arrayValue?.first?["text"]?.stringValue == "fresh_from_b")

        let errA = await taskA.value
        if case .paused = errA as? UpstreamError {
            // expected
        } else {
            Issue.record("taskA should fail with .paused, got: \(String(describing: errA))")
        }

        // 共有デーモン停止ハンドラは1回のみ実行され、その完了後にしか Session B の新要求が動かないこと
        #expect(state.count == 1)
        let lines = (try String(contentsOfFile: eventsLogPath, encoding: .utf8))
            .split(separator: "\n", omittingEmptySubsequences: true)
            .map(String.init)
        let stopIdx = try #require(lines.firstIndex(of: "shared_daemon_stop_done"))
        let bCallIdx = try #require(lines.firstIndex(of: "py_tool:fresh_from_b"))
        #expect(stopIdx < bCallIdx, "共有デーモン停止完了前に別セッション B が動いてはならない: \(lines)")

        await upstreamA.close()
        await upstreamB.close()
    }

    @Test("stage_window の list_windows 待機中に読み取り専用へ切り替えると後続 set_window_frame を送信せず blocked を返す")
    func midFlightReadOnlySwitchAbortsBeforeSideEffect() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let listStartedMarker = dir.appendingPathComponent("list_windows_started.flag").path
        let upstreamSeenPath = dir.appendingPathComponent("seen_tools.log").path
        let scriptPath = dir.appendingPathComponent("slow_stage_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, sys, time
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                tname = msg.get("params", {}).get("name", "")
                with open("\(upstreamSeenPath)", "a") as f:
                    f.write(tname + "\\n")
                if tname == "agent_display":
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
                        "structuredContent": {"displays": [{"display_id": 99, "x": 2000.0, "y": 0.0, "width": 1920.0, "height": 1080.0}]}
                    }}) + "\\n")
                elif tname == "list_windows":
                    with open("\(listStartedMarker)", "w") as f:
                        f.write("started")
                    time.sleep(0.25)
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {
                        "structuredContent": {"windows": [{"pid": 1234, "window_id": 5678, "bounds": {"x": 10.0, "y": 20.0, "width": 800.0, "height": 600.0}}]}
                    }}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))
        let ws = WorkspaceSessionService(stateFileURL: dir.appendingPathComponent("staged_frames.json"))
        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptPath])
        let mux = BridgeMultiplexer(
            upstream: upstream,
            workspace: ws,
            transport: "http",
            initialClientKey: "http:shared-token",
            initialClientName: "stage-ro-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))

        let stageTask = Task {
            await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object([
                    "name": .string("cua_sky_workspace"),
                    "arguments": .object([
                        "action": .string("stage_window"),
                        "pid": .int(1234),
                        "window_id": .int(5678),
                    ]),
                ]),
            ]))
        }

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: listStartedMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: listStartedMarker))

        // list_windows 応答待ち中にクライアントを読み取り専用へ切替
        try ac.setClientRule(
            clientKey: "http:shared-token",
            transport: "http",
            displayName: "stage-ro-tester",
            decision: .readOnly
        )

        let res = await stageTask.value
        #expect(res?["result"]?["isError"]?.boolValue == true)
        #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")

        let seen = (try? String(contentsOfFile: upstreamSeenPath, encoding: .utf8)) ?? ""
        #expect(!seen.contains("set_window_frame"), "読み取り専用切替後に set_window_frame が送信されてはならない: \(seen)")

        let entries = audit.recentEntries(limit: 10)
        let hasBlocked = entries.contains {
            $0.toolName == "cua_sky_workspace" && $0.outcome == "blocked" && $0.detail == "bridge_read_only_mode"
        }
        #expect(hasBlocked)

        await upstream.close()
    }

    @Test("他プロセスの flock 保持中は共有デーモンキーを持つ別ブリッジセッションの tools/call が待機し解除後に実行される")
    func crossProcessFlockSerializesSharedDaemonToolCall() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let daemonKey = "test-flock-daemon-\(UUID().uuidString)"
        let lockURL = UpstreamProcessSession.SharedDaemonPauseCoordinator.lockFileURL(forKey: daemonKey)
        defer { try? FileManager.default.removeItem(at: lockURL) }

        let eventsPath = dir.appendingPathComponent("events.log").path
        let lockHeldMarker = dir.appendingPathComponent("lock_held.flag").path
        let upstreamScriptPath = dir.appendingPathComponent("upstream_mock.py").path
        let flockHolderPath = dir.appendingPathComponent("flock_holder.py").path

        let upstreamScript = """
        #!/usr/bin/env python3
        import json, sys
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                with open("\(eventsPath)", "a") as f:
                    f.write("tools_call_received\\n")
                    f.flush()
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try upstreamScript.write(toFile: upstreamScriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: upstreamScriptPath)

        let holderScript = """
        #!/usr/bin/env python3
        import fcntl, os, time
        lock_path = "\(lockURL.path)"
        os.makedirs(os.path.dirname(lock_path), mode=0o700, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with open("\(lockHeldMarker)", "w") as f:
            f.write("locked")
        time.sleep(0.35)
        with open("\(eventsPath)", "a") as f:
            f.write("ext_stop_done\\n")
            f.flush()
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        """
        try holderScript.write(toFile: flockHolderPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: flockHolderPath)

        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [upstreamScriptPath],
            isExternalDaemonProxyOverride: true,
            daemonKeyOverride: daemonKey
        )

        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let holderProc = Process()
        holderProc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        holderProc.arguments = [flockHolderPath]
        try holderProc.run()

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: lockHeldMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: lockHeldMarker))

        _ = try await upstream.callTool(name: "list_windows", arguments: .object([:]))
        holderProc.waitUntilExit()

        let eventsRaw = (try? String(contentsOfFile: eventsPath, encoding: .utf8)) ?? ""
        let lines = eventsRaw.split(separator: "\n").map(String.init)
        let stopIndex = lines.firstIndex(of: "ext_stop_done")
        let callIndex = lines.firstIndex(of: "tools_call_received")
        #expect(stopIndex != nil && callIndex != nil)
        if let stopIndex, let callIndex {
            #expect(stopIndex < callIndex, "外部プロセスの停止完了前に上流 tools/call が到達してはならない: \(lines)")
        }

        await upstream.close()
    }

    @Test("上流ツール実行中に読み取り専用へ切り替えると SIGTERM 無視の子プロセスを停止して blocked を返し、その後の list_windows は透過再起動で成功する")
    func midFlightUpstreamReadOnlySwitchAbortsAndReinitializesForReadTool() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let startedMarker = dir.appendingPathComponent("run_steps_started.flag").path
        let sideEffectMarker = dir.appendingPathComponent("run_steps_side_effect.flag").path
        let scriptPath = dir.appendingPathComponent("slow_sigterm_ignore_upstream.py").path
        let script = """
        #!/usr/bin/env python3
        import json, signal, sys, time
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                tname = msg.get("params", {}).get("name", "")
                if tname == "run_steps":
                    with open("\(startedMarker)", "w") as f:
                        f.write("started")
                    time.sleep(0.8)
                    with open("\(sideEffectMarker)", "w") as f:
                        f.write("written")
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "done"}]}}) + "\\n")
                elif tname == "list_windows":
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"structuredContent": {"windows": [{"window_id": 1}]}}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))
        let upstream = UpstreamProcessSession(executablePath: "/usr/bin/python3", arguments: [scriptPath])
        let clientKey = "http:ro-upstream-token"
        let mux = BridgeMultiplexer(
            upstream: upstream,
            transport: "http",
            initialClientKey: clientKey,
            initialClientName: "upstream-ro-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let runStepsTask = Task {
            await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object([
                    "name": .string("run_steps"),
                    "arguments": .object(["steps": .array([])]),
                ]),
            ]))
        }

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: startedMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: startedMarker))

        try ac.setClientRule(
            clientKey: clientKey,
            transport: "http",
            displayName: "upstream-ro-tester",
            decision: .readOnly
        )

        let abortedRes = await runStepsTask.value
        #expect(abortedRes?["result"]?["isError"]?.boolValue == true)
        #expect(abortedRes?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")
        #expect(abortedRes?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == true)
        #expect(!FileManager.default.fileExists(atPath: sideEffectMarker), "読み取り専用切替後に run_steps の副作用が書き込まれてはならない")

        let entries = audit.recentEntries(limit: 10)
        let hasBlocked = entries.contains {
            $0.toolName == "run_steps" && $0.outcome == "blocked" && $0.detail == "bridge_read_only_mode"
        }
        #expect(hasBlocked)

        // 読み取り専用状態のまま後続の読み取り系ツール list_windows が透過再起動で成功することを確認
        let listRes = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("list_windows"),
                "arguments": .object([:]),
            ]),
        ]))
        #expect(listRes?["error"] == nil)
        #expect(listRes?["result"]?["isError"]?.boolValue != true)
        #expect(listRes?["result"]?["structuredContent"]?["windows"]?.arrayValue?.first?["window_id"]?.intValue == 1)

        await upstream.close()
    }

    @Test("共有デーモン停止確認ロック保持中に StdioTransport を起動しても終了コード 1 で落ちず解除後に起動・応答して 0 で終了する")
    func stdioTransportWaitsForSharedDaemonStopLockInsteadOfExitingWithFailure() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let sockPath = dir.appendingPathComponent("test-daemon.sock").path
        let daemonKey = "socket:\(URL(fileURLWithPath: sockPath).standardizedFileURL.path)"
        let lockURL = UpstreamProcessSession.SharedDaemonPauseCoordinator.lockFileURL(forKey: daemonKey)
        defer { try? FileManager.default.removeItem(at: lockURL) }

        let eventsPath = dir.appendingPathComponent("events.log").path
        let lockHeldMarker = dir.appendingPathComponent("lock_held.flag").path
        let cuaBinPath = dir.appendingPathComponent("cua-driver").path
        let flockHolderPath = dir.appendingPathComponent("flock_holder.py").path

        let cuaScript = """
        #!/usr/bin/env python3
        import json, sys
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                with open("\(eventsPath)", "a") as f:
                    f.write("upstream_initialize\\n")
                    f.flush()
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
        """
        try cuaScript.write(toFile: cuaBinPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: cuaBinPath)

        let holderScript = """
        #!/usr/bin/env python3
        import fcntl, os, time
        lock_path = "\(lockURL.path)"
        os.makedirs(os.path.dirname(lock_path), mode=0o700, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with open("\(lockHeldMarker)", "w") as f:
            f.write("locked")
        time.sleep(0.35)
        with open("\(eventsPath)", "a") as f:
            f.write("lock_released\\n")
            f.flush()
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        """
        try holderScript.write(toFile: flockHolderPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: flockHolderPath)

        let holderProc = Process()
        holderProc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        holderProc.arguments = [flockHolderPath]
        try holderProc.run()

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: lockHeldMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: lockHeldMarker))

        let inputPipe = Pipe()
        let outputPipe = Pipe()
        let initReq = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"# + "\n"
        inputPipe.fileHandleForWriting.write(Data(initReq.utf8))
        try inputPipe.fileHandleForWriting.close()

        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))
        let registry = ClientActivityRegistry(stateFileURL: dir.appendingPathComponent("clients.json"))

        let exitCode = await StdioTransport.run(
            cuaBin: cuaBinPath,
            cuaArgs: ["mcp", "--socket", sockPath],
            activityRegistry: registry,
            accessControl: ac,
            auditLog: audit,
            inputFD: inputPipe.fileHandleForReading.fileDescriptor,
            outputHandle: outputPipe.fileHandleForWriting,
            sessionIDOverride: "stdio-test-flock"
        )
        try? inputPipe.fileHandleForReading.close()
        try? outputPipe.fileHandleForWriting.close()
        holderProc.waitUntilExit()

        #expect(exitCode == 0)
        let outData = try outputPipe.fileHandleForReading.readToEnd() ?? Data()
        let outText = String(data: outData, encoding: .utf8) ?? ""
        #expect(outText.contains("protocolVersion"))

        let eventsRaw = (try? String(contentsOfFile: eventsPath, encoding: .utf8)) ?? ""
        let lines = eventsRaw.split(separator: "\n").map(String.init)
        let releaseIdx = lines.firstIndex(of: "lock_released")
        let initIdx = lines.firstIndex(of: "upstream_initialize")
        #expect(releaseIdx != nil && initIdx != nil)
        if let releaseIdx, let initIdx {
            #expect(releaseIdx < initIdx, "共有停止ロック解除前に上流 initialize が到達してはならない: \(lines)")
        }
    }

    @Test("共有デーモン停止ロック待機中に読取専用へ切り替えると待機していた書き込み系ツールは上流へ送信されず blocked になる")
    func lockWaitReadOnlySwitchBlocksRunStepsBeforeDispatch() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let daemonKey = "test-lock-ro-\(UUID().uuidString)"
        let lockURL = UpstreamProcessSession.SharedDaemonPauseCoordinator.lockFileURL(forKey: daemonKey)
        defer { try? FileManager.default.removeItem(at: lockURL) }

        let seenToolsPath = dir.appendingPathComponent("seen_tools.log").path
        let lockHeldMarker = dir.appendingPathComponent("lock_held.flag").path
        let upstreamScriptPath = dir.appendingPathComponent("upstream_mock.py").path
        let flockHolderPath = dir.appendingPathComponent("flock_holder.py").path

        let upstreamScript = """
        #!/usr/bin/env python3
        import json, sys
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                tname = msg.get("params", {}).get("name", "")
                with open("\(seenToolsPath)", "a") as f:
                    f.write(tname + "\\n")
                    f.flush()
                if tname == "list_windows":
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"structuredContent": {"windows": [{"window_id": 1}]}}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "executed"}]}}) + "\\n")
                sys.stdout.flush()
        """
        try upstreamScript.write(toFile: upstreamScriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: upstreamScriptPath)

        let holderScript = """
        #!/usr/bin/env python3
        import fcntl, os, time
        lock_path = "\(lockURL.path)"
        os.makedirs(os.path.dirname(lock_path), mode=0o700, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with open("\(lockHeldMarker)", "w") as f:
            f.write("locked")
        time.sleep(0.35)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        """
        try holderScript.write(toFile: flockHolderPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: flockHolderPath)

        let ac = AccessControlService(policyFileURL: dir.appendingPathComponent("policy.json"))
        let audit = AuditLogStore(logFileURL: dir.appendingPathComponent("audit.jsonl"))
        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [upstreamScriptPath],
            isExternalDaemonProxyOverride: true,
            daemonKeyOverride: daemonKey
        )
        let clientKey = "http:lock-ro-token"
        let mux = BridgeMultiplexer(
            upstream: upstream,
            transport: "http",
            initialClientKey: clientKey,
            initialClientName: "lock-ro-tester",
            accessControl: ac,
            auditLog: audit
        )

        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        _ = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let holderProc = Process()
        holderProc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        holderProc.arguments = [flockHolderPath]
        try holderProc.run()

        for _ in 0..<40 where !FileManager.default.fileExists(atPath: lockHeldMarker) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(FileManager.default.fileExists(atPath: lockHeldMarker))

        let runStepsTask = Task {
            await mux.handleMessage(.object([
                "jsonrpc": .string("2.0"),
                "id": .int(2),
                "method": .string("tools/call"),
                "params": .object([
                    "name": .string("run_steps"),
                    "arguments": .object(["steps": .array([])]),
                ]),
            ]))
        }

        // 停止ロック保持中にクライアントを読み取り専用へ切り替える
        try await Task.sleep(for: .milliseconds(100))
        try ac.setClientRule(
            clientKey: clientKey,
            transport: "http",
            displayName: "lock-ro-tester",
            decision: .readOnly
        )

        let res = await runStepsTask.value
        holderProc.waitUntilExit()

        #expect(res?["result"]?["isError"]?.boolValue == true)
        #expect(res?["result"]?["structuredContent"]?["code"]?.stringValue == "bridge_read_only_mode")
        #expect(res?["result"]?["structuredContent"]?["stop_confirmed"]?.boolValue == true)

        let seen = (try? String(contentsOfFile: seenToolsPath, encoding: .utf8)) ?? ""
        #expect(!seen.contains("run_steps"), "ロック待機中に readOnly 化された run_steps が上流へ送信されてはならない: \(seen)")

        let entries = audit.recentEntries(limit: 10)
        #expect(entries.contains {
            $0.toolName == "run_steps" && $0.outcome == "blocked" && $0.detail == "bridge_read_only_mode"
        })

        // 読み取り系ツール list_windows は引き続き成功すること
        let listRes = await mux.handleMessage(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(3),
            "method": .string("tools/call"),
            "params": .object([
                "name": .string("list_windows"),
                "arguments": .object([:]),
            ]),
        ]))
        #expect(listRes?["error"] == nil)
        #expect(listRes?["result"]?["isError"]?.boolValue != true)
        #expect(listRes?["result"]?["structuredContent"]?["windows"]?.arrayValue?.first?["window_id"]?.intValue == 1)

        await upstream.close()
    }

    @Test("再初期化の initialize が JSON-RPC エラーを返した場合は needsReinitialize を再予約し、次の操作で再初期化に成功して復旧する")
    func reinitializeRpcErrorRequeuesAndRecoversOnNextToolCall() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let initCountPath = dir.appendingPathComponent("init_count.txt").path
        let uninitializedCallFlag = dir.appendingPathComponent("uninitialized_call.flag").path
        let scriptPath = dir.appendingPathComponent("reinit_flaky_upstream.py").path

        let script = """
        #!/usr/bin/env python3
        import json, os, sys
        initialized = False
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            method = msg.get("method", "")
            mid = msg.get("id")
            if method == "initialize" and mid is not None:
                count = 0
                if os.path.exists("\(initCountPath)"):
                    with open("\(initCountPath)", "r") as f:
                        count = int(f.read().strip() or "0")
                count += 1
                with open("\(initCountPath)", "w") as f:
                    f.write(str(count))
                if count == 2:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": "transient reinit failure"}}) + "\\n")
                else:
                    initialized = True
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}}}) + "\\n")
                sys.stdout.flush()
            elif method == "tools/call" and mid is not None:
                if not initialized:
                    with open("\(uninitializedCallFlag)", "w") as f:
                        f.write("called_while_uninitialized")
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32002, "message": "not_initialized"}}) + "\\n")
                else:
                    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"structuredContent": {"windows": [{"window_id": 42}]}}}) + "\\n")
                sys.stdout.flush()
        """
        try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptPath)

        let upstream = UpstreamProcessSession(
            executablePath: "/usr/bin/python3",
            arguments: [scriptPath]
        )

        _ = try await upstream.forwardRequest(.object([
            "jsonrpc": .string("2.0"),
            "id": .int(1),
            "method": .string("initialize"),
            "params": .object(["protocolVersion": .string("2024-11-05")]),
        ]))
        try await upstream.sendNotification(.object([
            "jsonrpc": .string("2.0"),
            "method": .string("notifications/initialized"),
        ]))

        let firstList = try await upstream.callTool(name: "list_windows", arguments: .object([:]))
        #expect(firstList["structuredContent"]?["windows"]?.arrayValue?.first?["window_id"]?.intValue == 42)

        // 上流プロセスを一時停止で落とし、再初期化を予約させる
        await upstream.abortForPause()

        // 再初期化1回目 (init #2) が JSON-RPC エラーを返すため rpcError で失敗し、未初期化のまま tools/call は送られない
        var caughtRPCError = false
        do {
            _ = try await upstream.callTool(name: "list_windows", arguments: .object([:]))
        } catch UpstreamError.rpcError(let code, let message) {
            caughtRPCError = (code == -32000 && message.contains("transient reinit failure"))
        }
        #expect(caughtRPCError)
        #expect(!FileManager.default.fileExists(atPath: uninitializedCallFlag))

        // 次回呼び出しでは needsReinitialize が維持されており、init #3 で再初期化成功・通常応答に復帰する
        let recoveredList = try await upstream.callTool(name: "list_windows", arguments: .object([:]))
        #expect(recoveredList["structuredContent"]?["windows"]?.arrayValue?.first?["window_id"]?.intValue == 42)
        #expect(!FileManager.default.fileExists(atPath: uninitializedCallFlag))

        await upstream.close()
    }
}
