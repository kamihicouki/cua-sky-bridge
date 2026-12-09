import ApplicationServices
import CoreGraphics
import CuaSkyBridgeCore
import Foundation

@main
struct CuaSkyBridgeCLI {
    /// 同期エントリーポイントにすることで、AppKit (`NSApp.run()`) が MainActor の非同期ジョブを塞がないようにする
    static func main() {
        let rawArgs = Array(CommandLine.arguments.dropFirst())
        // Finder / LaunchServices 経由のダブルクリック起動時は "-psn_..." 引数が渡る場合がある
        let args = rawArgs.filter { !$0.hasPrefix("-psn_") }

        if args.contains("--help") || args.contains("-h") {
            printUsage()
            return
        }
        if args.contains("--version") || args.contains("-v") {
            print("cua-sky-bridge \(BridgeMultiplexer.bridgeVersion)")
            return
        }

        // 引数なしでアプリを起動した場合は、設定済み HTTP LaunchAgent が停止していれば非破壊で起動し UI を開く
        if args.isEmpty {
            let cuaBin = resolveDefaultCuaBin()
            let discovered = LaunchAgentDiscovery.discoverHTTPBridgeAgent()
            if let agent = discovered, !LaunchAgentDiscovery.isAgentRunning(label: agent.label) {
                if agent.usesMenubar {
                    if !MenuBarAppController.isLockHeldByAnotherProcess(),
                       LaunchAgentDiscovery.bootstrapOrKickstart(agent: agent),
                       MenuBarAppController.waitForAnotherInstanceReady(timeoutSeconds: 5.0)
                    {
                        MenuBarAppController.postOpenSetupNotification()
                        RunLoop.current.run(until: Date().addingTimeInterval(0.05))
                        return
                    }
                } else {
                    // ヘッドレス LaunchAgent の場合は既存 UI ロックに影響せず裏で起動して GUI を開く
                    _ = LaunchAgentDiscovery.bootstrapOrKickstart(agent: agent)
                }
            }

            MainActor.assumeIsolated {
                _ = MenuBarAppController.runIfLockAcquired(
                    cuaBin: cuaBin,
                    httpHost: discovered?.host ?? "127.0.0.1",
                    httpPort: discovered?.port ?? 8766,
                    launchAgentLabel: discovered?.label,
                    launchAgentPlistPath: discovered?.plistPath,
                    httpServer: nil,
                    showWindowOnLaunch: true
                )
            }
            return
        }

        let cmd = args[0]
        let rest = Array(args.dropFirst())

        switch cmd {
        case "gui":
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let explicitPort = parseOption("--http-port", in: rest).flatMap { UInt16($0) }
            let explicitLabel = parseOption("--launchagent-label", in: rest)
            let discovered = LaunchAgentDiscovery.discoverHTTPBridgeAgent(
                matchingLabel: explicitLabel,
                matchingPort: explicitPort
            )
            let host = discovered?.host ?? "127.0.0.1"
            let port = explicitPort ?? discovered?.port ?? 8766
            let launchLabel = explicitLabel ?? discovered?.label
            MainActor.assumeIsolated {
                _ = MenuBarAppController.runIfLockAcquired(
                    cuaBin: cuaBin,
                    httpHost: host,
                    httpPort: port,
                    launchAgentLabel: launchLabel,
                    launchAgentPlistPath: discovered?.plistPath,
                    httpServer: nil,
                    showWindowOnLaunch: true
                )
            }

        case "mcp":
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let exitCode = runAsyncAndWait {
                await StdioTransport.run(cuaBin: cuaBin)
            }
            exit(exitCode)

        case "serve-http":
            let host = parseOption("--host", in: rest) ?? "127.0.0.1"
            let portStr = parseOption("--port", in: rest) ?? "8766"
            guard let port = UInt16(portStr) else {
                fputs("ERROR: 不正なポート番号: \(portStr)\n", stderr)
                exit(1)
            }
            guard let tokenFile = parseOption("--token-file", in: rest) else {
                fputs("ERROR: --token-file <path> が必須です\n", stderr)
                exit(1)
            }
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let withMenubar = rest.contains("--menubar")
            let launchLabel = parseOption("--launchagent-label", in: rest)

            let token: String
            do {
                token = try BearerAuth.loadValidatedToken(atPath: tokenFile)
            } catch {
                fputs("ERROR: \(error)\n", stderr)
                exit(1)
            }

            let server = HTTPBridgeServer(
                host: host,
                port: port,
                bearerToken: token,
                cuaBin: cuaBin,
                runtimeStatusDirectoryURL: BridgeDiagnostics.defaultRuntimeStatusDirectoryURL
            )
            do {
                try server.start()
                fputs("[cua-sky-bridge] Streamable HTTP listening on http://\(host):\(server.boundPort)/mcp\n", stderr)
            } catch {
                fputs("ERROR: HTTP サーバーの起動に失敗しました: \(error)\n", stderr)
                exit(1)
            }

            if withMenubar {
                let launchedUI = MainActor.assumeIsolated {
                    MenuBarAppController.runIfLockAcquired(
                        cuaBin: cuaBin,
                        httpHost: host,
                        httpPort: server.boundPort,
                        launchAgentLabel: launchLabel,
                        httpServer: server,
                        showWindowOnLaunch: false
                    )
                }
                if launchedUI {
                    return
                }
                // ロックを他プロセスが保持していた場合はヘッドレス待機へフォールバックし HTTP を止めない
            }

            runHeadlessHTTPUntilSignal(server: server)

        case "doctor":
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let portStr = parseOption("--http-port", in: rest)
            let httpPort = portStr.flatMap { UInt16($0) }
            let asJSON = rest.contains("--json")
            let exitCode: Int32 = runAsyncAndWait {
                await runDoctor(cuaBin: cuaBin, httpPort: httpPort, asJSON: asJSON)
                return 0
            }
            exit(exitCode)

        case "clients":
            let exitCode = runAsyncAndWait {
                await runClientsCommand(args: rest)
            }
            exit(exitCode)

        default:
            fputs("不明なサブコマンド: \(cmd)\n", stderr)
            printUsage()
            exit(1)
        }
    }

    private final class AsyncResultBox<V: Sendable>: @unchecked Sendable {
        var value: V?
    }

    private static func runAsyncAndWait<T: Sendable>(_ operation: @escaping @Sendable () async -> T) -> T {
        let box = AsyncResultBox<T>()
        let sem = DispatchSemaphore(value: 0)
        Task.detached(priority: .userInitiated) {
            box.value = await operation()
            sem.signal()
        }
        sem.wait()
        return box.value!
    }

    private static func runHeadlessHTTPUntilSignal(server: HTTPBridgeServer) -> Never {
        let sem = DispatchSemaphore(value: 0)
        let sigQueue = DispatchQueue(label: "io.github.kamihicouki.cua-sky-bridge.signal")
        let sigSourceInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
        let sigSourceTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)

        sigSourceInt.setEventHandler {
            sigSourceInt.cancel()
            sigSourceTerm.cancel()
            sem.signal()
        }
        sigSourceTerm.setEventHandler {
            sigSourceInt.cancel()
            sigSourceTerm.cancel()
            sem.signal()
        }
        sigSourceInt.resume()
        sigSourceTerm.resume()

        sem.wait()
        runAsyncAndWait {
            await server.stop()
            return ()
        }
        exit(0)
    }

    private static func runDoctor(cuaBin: String, httpPort: UInt16?, asJSON: Bool) async {
        let snap = await BridgeDiagnostics.collect(cuaBin: cuaBin, httpPort: httpPort)

        if asJSON {
            print((try? snap.toJSON().serializedString(prettyPrinted: true)) ?? "{}")
            return
        }

        print("cua-sky-bridge \(snap.bridgeVersion)")
        print("  cua-driver:        \(snap.cuaExecutable ? "✅" : "❌") \(snap.cuaBin) (\(snap.cuaVersion))")
        print("  Existing Profile:  \(snap.cuaExistingProfileGranted ? "✅ --grant existing-profile" : "⚠️ not granted")")
        print("  SkyLight Spaces:   \(snap.spaceEnumSupported ? "✅" : "❌") (active_space_id=\(snap.activeSpaceID.map(String.init) ?? "unknown"))")
        print("  AX RemoteToken:    \(snap.remoteTokenSupported ? "✅" : "❌")")
        let sourceSuffix = snap.bridgePermissionsSource == "http_bridge_process" ? " (via HTTP bridge)" : ""
        print("  Bridge AX TCC:     \(snap.bridgeAXTrusted ? "✅ on\(sourceSuffix)" : "⚠️ off (CuaDriver.app fallback active; grant CuaSkyBridge.app for off-Space native AX)")")
        print("  Bridge Screen TCC: \(snap.bridgeScreenRecording ? "✅ on\(sourceSuffix)" : "⚠️ off (primary display falls back to CuaDriver.app; grant CuaSkyBridge.app for sub-display capture)")")
        if let port = snap.httpPort {
            print("  HTTP Bridge:       \(snap.httpHealthy ? "✅ listening" : "⚠️ unreachable") (\(snap.httpHost):\(port))")
        }
        print("  Active Displays:   \(snap.displays.count)")
        for d in snap.displays {
            print("    - display_id=\(d.displayID) main=\(d.isMain) bounds=(\(Int(d.x)),\(Int(d.y)),\(Int(d.width))x\(Int(d.height))) scale=\(d.scaleFactor) current_space=\(d.currentSpaceID.map(String.init) ?? "?")")
        }
        print("  Active Clients:    \(snap.activeClients.count)")
        for client in snap.activeClients {
            let source = client.remoteAddress ?? client.parentProcessName ?? "pid \(client.ownerPID)"
            print("    - [\(client.transport)] \(client.clientName) (\(source)) [\(client.clientKey)] — \(client.statusSummary())")
        }
    }

    private static func runClientsCommand(args: [String]) async -> Int32 {
        let access = AccessControlService.shared
        let registry = ClientActivityRegistry.shared
        let asJSON = args.contains("--json")
        let readOnlyFlag = args.contains("--readonly")
        let filtered = args.filter { $0 != "--json" && $0 != "--readonly" }

        if let sub = filtered.first {
            do {
                switch sub {
                case "token-create":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients token-create <label> [--readonly] [--json]\n", stderr)
                        return 1
                    }
                    let label = filtered[1]
                    let initialDecision: ClientDecision = readOnlyFlag ? .readOnly : .allow
                    let issued = try access.issueClientToken(label: label, decision: initialDecision)
                    if asJSON {
                        let out: JSONValue = .object([
                            "token": .string(issued.token),
                            "token_id": .string(issued.record.tokenID),
                            "client_key": .string(issued.record.clientKey),
                            "label": .string(issued.record.label),
                            "decision": .string(initialDecision.rawValue),
                        ])
                        print((try? out.serializedString(prettyPrinted: true)) ?? "{}")
                    } else {
                        print("Issued client token (再表示不可のため安全に保管してください):")
                        print("  label:      \(issued.record.label)")
                        print("  token_id:   \(issued.record.tokenID)")
                        print("  client_key: \(issued.record.clientKey)")
                        print("  decision:   \(initialDecision.rawValue)")
                        print("  token:      \(issued.token)")
                    }
                    return 0

                case "token-revoke":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients token-revoke <token_id>\n", stderr)
                        return 1
                    }
                    let tid = filtered[1]
                    _ = try access.revokeClientToken(tokenID: tid)
                    let targetKey = "http-token:\(tid)"
                    for c in registry.listActiveClients() where c.clientKey == targetKey {
                        try access.requestSessionDisconnect(sessionID: c.id)
                    }
                    print("Revoked token \(tid) (\(targetKey))")
                    return 0

                case "allow", "readonly", "deny":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients \(sub) <client_key>\n", stderr)
                        return 1
                    }
                    let key = filtered[1]
                    let decision: ClientDecision = (sub == "allow") ? .allow : (sub == "readonly" ? .readOnly : .deny)
                    let transport = key.split(separator: ":").first.map(String.init) ?? "mcp"
                    _ = try access.setClientRule(
                        clientKey: key,
                        transport: transport,
                        displayName: key,
                        decision: decision,
                        note: "CLI から設定"
                    )
                    if decision == .deny {
                        for c in registry.listActiveClients() where c.clientKey == key {
                            try access.requestSessionDisconnect(sessionID: c.id)
                        }
                    }
                    print("Updated \(key) -> \(decision.rawValue)")
                    return 0

                case "remove":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients remove <client_key>\n", stderr)
                        return 1
                    }
                    _ = try access.removeClientRule(clientKey: filtered[1])
                    print("Removed rule for \(filtered[1])")
                    return 0

                case "disconnect":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients disconnect <session_id>\n", stderr)
                        return 1
                    }
                    try access.requestSessionDisconnect(sessionID: filtered[1])
                    print("Requested disconnect for session \(filtered[1])")
                    return 0

                case "mode":
                    guard filtered.count >= 2, let m = GlobalExecutionMode(rawValue: filtered[1] == "readonly" ? "read_only" : filtered[1]) else {
                        fputs("USAGE: cua-sky-bridge clients mode <normal|readonly|paused>\n", stderr)
                        return 1
                    }
                    _ = try access.setGlobalExecutionMode(m)
                    print("Execution mode -> \(m.rawValue)")
                    return 0

                case "policy":
                    guard filtered.count >= 2 else {
                        fputs("USAGE: cua-sky-bridge clients policy <open|approval>\n", stderr)
                        return 1
                    }
                    let nextMode: AccessMode
                    switch filtered[1] {
                    case "open", "allow_by_default": nextMode = .allowByDefault
                    case "approval", "approval_required": nextMode = .approvalRequired
                    default:
                        fputs("ERROR: 不明なポリシー: \(filtered[1])\n", stderr)
                        return 1
                    }
                    let active = registry.listActiveClients()
                    _ = try access.setAccessMode(nextMode, autoAllowClients: active)
                    print("Access mode -> \(nextMode.rawValue)")
                    return 0

                case "restore-windows":
                    let res = await WorkspaceSessionService.shared.restoreAllStagedWindows()
                    print("Restored windows: ok=\(res.restored), failed=\(res.failed)")
                    return 0

                default:
                    fputs("不明な clients サブコマンド: \(sub)\n", stderr)
                    return 1
                }
            } catch {
                fputs("ERROR: \(error)\n", stderr)
                return 1
            }
        }

        let policy = access.currentState()
        let active = registry.listActiveClients()
        let logs = AuditLogStore.shared.recentEntries(limit: 10)
        let staged = await WorkspaceSessionService.shared.listStagedWindows()

        if asJSON {
            let obj: JSONValue = .object([
                "policy": policy.toJSON(),
                "active_clients": .array(active.map { $0.toJSON() }),
                "recent_audit_logs": .array(logs.map { $0.toJSON() }),
                "staged_window_count": .int(Int64(staged.count)),
            ])
            print((try? obj.serializedString(prettyPrinted: true)) ?? "{}")
            return 0
        }

        print("Access Policy:   mode=\(policy.accessMode.rawValue), execution=\(policy.globalExecutionMode.rawValue)")
        print("Staged Windows:  \(staged.count)")
        print("Active Clients:  \(active.count)")
        for c in active {
            let src = c.remoteAddress ?? c.parentProcessName ?? "pid \(c.ownerPID)"
            print("  - \(c.id) | [\(c.transport)] \(c.clientName) (\(src)) key=\(c.clientKey) | \(c.statusSummary())")
        }
        print("Access Rules:    \(policy.sortedRules.count)")
        for r in policy.sortedRules {
            print("  - \(r.clientKey) => \(r.decision.rawValue) (\(r.displayName))")
        }
        print("Client Tokens:   \(policy.clientTokens.count)")
        for t in policy.clientTokens {
            print("  - \(t.tokenID) | \(t.label) (\(t.clientKey))")
        }
        print("Recent Logs:     \(logs.count)")
        for e in logs {
            print("  - [\(e.outcome)] \(e.clientName) -> \(e.toolName) (\(e.durationMs)ms)")
        }
        return 0
    }

    private static func parseOption(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
            return nil
        }
        return args[idx + 1]
    }

    private static func resolveDefaultCuaBin() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/.local/bin/cua-driver",
            "/Applications/CuaDriver.app/Contents/MacOS/cua-driver",
            "/opt/homebrew/bin/cua-driver",
            "/usr/local/bin/cua-driver",
        ]
        for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
            return c
        }
        return "cua-driver"
    }

    private static func printUsage() {
        print("""
        cua-sky-bridge \(BridgeMultiplexer.bridgeVersion) - Non-intrusive multi-Space & multi-display MCP multiplexer for Cua Driver

        USAGE:
          cua-sky-bridge                              初期設定・権限ガイド GUI を開く
          cua-sky-bridge gui [--http-port 8766] [--launchagent-label <label>]
          cua-sky-bridge mcp [--cua-bin <path>]
          cua-sky-bridge serve-http [--host 127.0.0.1] [--port 8766] --token-file <path> [--cua-bin <path>] [--menubar] [--launchagent-label <label>]
          cua-sky-bridge doctor [--cua-bin <path>] [--http-port <port>] [--json]
          cua-sky-bridge clients [--json | token-create <label> [--readonly] | token-revoke <token_id> | allow|readonly|deny|remove <key> | disconnect <sid> | mode <normal|readonly|paused> | policy <open|approval> | restore-windows]
          cua-sky-bridge --version
        """)
    }
}
