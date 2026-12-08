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
                cuaBin: cuaBin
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
        print("  Bridge AX TCC:     \(snap.bridgeAXTrusted ? "✅ on" : "⚠️ off (CuaDriver.app fallback active; grant CuaSkyBridge.app for off-Space native AX)")")
        print("  Bridge Screen TCC: \(snap.bridgeScreenRecording ? "✅ on" : "⚠️ off (primary display falls back to CuaDriver.app; grant CuaSkyBridge.app for sub-display capture)")")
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
            print("    - [\(client.transport)] \(client.clientName) (\(source)) — \(client.statusSummary())")
        }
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
          cua-sky-bridge --version
        """)
    }
}
