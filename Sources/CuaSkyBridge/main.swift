import ApplicationServices
import CoreGraphics
import CuaSkyBridgeCore
import Foundation

@main
struct CuaSkyBridgeCLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.isEmpty || args.contains("--help") || args.contains("-h") {
            printUsage()
            return
        }
        if args.contains("--version") || args.contains("-v") {
            print("cua-sky-bridge \(BridgeMultiplexer.bridgeVersion)")
            return
        }

        let cmd = args[0]
        let rest = Array(args.dropFirst())

        switch cmd {
        case "mcp":
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let code = await StdioTransport.run(cuaBin: cuaBin)
            exit(code)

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

            // SIGINT / SIGTERM 受信まで待機
            let sigSourceInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
            let sigSourceTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
            signal(SIGINT, SIG_IGN)
            signal(SIGTERM, SIG_IGN)

            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                sigSourceInt.setEventHandler {
                    sigSourceInt.cancel()
                    sigSourceTerm.cancel()
                    cont.resume()
                }
                sigSourceTerm.setEventHandler {
                    sigSourceInt.cancel()
                    sigSourceTerm.cancel()
                    cont.resume()
                }
                sigSourceInt.resume()
                sigSourceTerm.resume()
            }
            await server.stop()
            exit(0)

        case "doctor":
            let cuaBin = parseOption("--cua-bin", in: rest) ?? resolveDefaultCuaBin()
            let asJSON = rest.contains("--json")
            await runDoctor(cuaBin: cuaBin, asJSON: asJSON)

        default:
            fputs("不明なサブコマンド: \(cmd)\n", stderr)
            printUsage()
            exit(1)
        }
    }

    private static func runDoctor(cuaBin: String, asJSON: Bool) async {
        let displays = TopologyService.collectDisplays()
        let activeSpace = SkyLightBridge.shared.activeSpaceID()
        let axTrusted = AXIsProcessTrusted()
        let screenOK = CGPreflightScreenCaptureAccess()
        let remoteTokenSupported = SkyLightBridge.shared.supportsRemoteToken
        let spaceEnumSupported = SkyLightBridge.shared.supportsSpaceEnumeration
        let cuaExists = FileManager.default.isExecutableFile(atPath: cuaBin)

        var cuaVersion = "unknown"
        if cuaExists {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: cuaBin)
            proc.arguments = ["--version"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                cuaVersion = String(data: data, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? "unknown"
            }
        }

        if asJSON {
            let obj: JSONValue = .object([
                "bridge_version": .string(BridgeMultiplexer.bridgeVersion),
                "cua_bin": .string(cuaBin),
                "cua_executable": .bool(cuaExists),
                "cua_version": .string(cuaVersion),
                "bridge_permissions": .object([
                    "accessibility": .bool(axTrusted),
                    "screen_recording": .bool(screenOK),
                ]),
                "skylight": .object([
                    "remote_token_supported": .bool(remoteTokenSupported),
                    "space_enum_supported": .bool(spaceEnumSupported),
                    "active_space_id": activeSpace.map { .int(Int64($0)) } ?? .null,
                ]),
                "displays": .array(displays.map { $0.toJSON() }),
            ])
            print((try? obj.serializedString(prettyPrinted: true)) ?? "{}")
            return
        }

        print("cua-sky-bridge \(BridgeMultiplexer.bridgeVersion)")
        print("  cua-driver:        \(cuaExists ? "✅" : "❌") \(cuaBin) (\(cuaVersion))")
        print("  SkyLight Spaces:   \(spaceEnumSupported ? "✅" : "❌") (active_space_id=\(activeSpace.map(String.init) ?? "unknown"))")
        print("  AX RemoteToken:    \(remoteTokenSupported ? "✅" : "❌")")
        print("  Bridge AX TCC:     \(axTrusted ? "✅ on" : "⚠️ off (CuaDriver.app fallback active; grant CuaSkyBridge.app for off-Space native AX)")")
        print("  Bridge Screen TCC: \(screenOK ? "✅ on" : "⚠️ off (primary display falls back to CuaDriver.app; grant CuaSkyBridge.app for sub-display capture)")")
        print("  Active Displays:   \(displays.count)")
        for d in displays {
            print("    - display_id=\(d.displayID) main=\(d.isMain) bounds=(\(Int(d.x)),\(Int(d.y)),\(Int(d.width))x\(Int(d.height))) scale=\(d.scaleFactor) current_space=\(d.currentSpaceID.map(String.init) ?? "?")")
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
          cua-sky-bridge mcp [--cua-bin <path>]
          cua-sky-bridge serve-http [--host 127.0.0.1] [--port 8766] --token-file <path> [--cua-bin <path>]
          cua-sky-bridge doctor [--cua-bin <path>] [--json]
          cua-sky-bridge --version
        """)
    }
}
