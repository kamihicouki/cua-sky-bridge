import ApplicationServices
import CoreGraphics
import Foundation

/// GUI・メニューバー・CLI `doctor` で共有するシステム診断スナップショット
public struct BridgeStatusSnapshot: Sendable, Equatable {
    public let bridgeVersion: String
    public let cuaBin: String
    public let cuaExecutable: Bool
    public let cuaVersion: String
    public let bridgeAXTrusted: Bool
    public let bridgeScreenRecording: Bool
    public let remoteTokenSupported: Bool
    public let spaceEnumSupported: Bool
    public let activeSpaceID: UInt64?
    public let displays: [DisplayDescriptor]
    public let httpHost: String
    public let httpPort: UInt16?
    public let httpHealthy: Bool
    public let cuaExistingProfileGranted: Bool
    public let activeClients: [ClientConnectionInfo]
    public let stagedWindowCount: Int

    public init(
        bridgeVersion: String,
        cuaBin: String,
        cuaExecutable: Bool,
        cuaVersion: String,
        bridgeAXTrusted: Bool,
        bridgeScreenRecording: Bool,
        remoteTokenSupported: Bool,
        spaceEnumSupported: Bool,
        activeSpaceID: UInt64?,
        displays: [DisplayDescriptor],
        httpHost: String,
        httpPort: UInt16?,
        httpHealthy: Bool,
        cuaExistingProfileGranted: Bool = false,
        activeClients: [ClientConnectionInfo] = [],
        stagedWindowCount: Int = 0
    ) {
        self.bridgeVersion = bridgeVersion
        self.cuaBin = cuaBin
        self.cuaExecutable = cuaExecutable
        self.cuaVersion = cuaVersion
        self.bridgeAXTrusted = bridgeAXTrusted
        self.bridgeScreenRecording = bridgeScreenRecording
        self.remoteTokenSupported = remoteTokenSupported
        self.spaceEnumSupported = spaceEnumSupported
        self.activeSpaceID = activeSpaceID
        self.displays = displays
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.httpHealthy = httpHealthy
        self.cuaExistingProfileGranted = cuaExistingProfileGranted
        self.activeClients = activeClients
        self.stagedWindowCount = stagedWindowCount
    }

    /// すべての権限とコンポーネントが揃っているか
    public var isFullyReady: Bool {
        cuaExecutable && bridgeAXTrusted && bridgeScreenRecording
    }

    /// `cua-sky-bridge doctor --json` 用の JSON 表現
    public func toJSON() -> JSONValue {
        .object([
            "bridge_version": .string(bridgeVersion),
            "cua_bin": .string(cuaBin),
            "cua_executable": .bool(cuaExecutable),
            "cua_version": .string(cuaVersion),
            "cua_existing_profile_granted": .bool(cuaExistingProfileGranted),
            "bridge_permissions": .object([
                "accessibility": .bool(bridgeAXTrusted),
                "screen_recording": .bool(bridgeScreenRecording),
            ]),
            "skylight": .object([
                "remote_token_supported": .bool(remoteTokenSupported),
                "space_enum_supported": .bool(spaceEnumSupported),
                "active_space_id": activeSpaceID.map { .int(Int64($0)) } ?? .null,
            ]),
            "http_bridge": .object([
                "host": .string(httpHost),
                "port": httpPort.map { .int(Int64($0)) } ?? .null,
                "healthy": .bool(httpHealthy),
            ]),
            "displays": .array(displays.map { $0.toJSON() }),
            "active_clients": .array(activeClients.map { $0.toJSON() }),
            "staged_window_count": .int(Int64(stagedWindowCount)),
        ])
    }
}

/// 現在の環境・TCC権限・ディスプレイ/Space・HTTPブリッジ稼働状況を収集するユーティリティ
public enum BridgeDiagnostics {
    public static func collect(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16? = nil,
        inProcessHTTPHealthy: Bool? = nil,
        cachedCuaVersion: String? = nil,
        cachedExistingProfileGranted: Bool? = nil,
        skyLight: SkyLightBridge = .shared,
        activityRegistry: ClientActivityRegistry = .shared,
        workspace: WorkspaceSessionService = .shared
    ) async -> BridgeStatusSnapshot {
        let cuaExists = FileManager.default.isExecutableFile(atPath: cuaBin)
        let cuaVersion: String
        if let cached = cachedCuaVersion, !cached.isEmpty, cached != "unknown" {
            cuaVersion = cached
        } else if cuaExists {
            cuaVersion = await readCuaVersion(cuaBin: cuaBin)
        } else {
            cuaVersion = "not installed"
        }

        let existingProfileGranted: Bool
        if let cached = cachedExistingProfileGranted {
            existingProfileGranted = cached
        } else if cuaExists {
            existingProfileGranted = await detectExistingProfileGranted(cuaBin: cuaBin)
        } else {
            existingProfileGranted = false
        }

        let displays = TopologyService.collectDisplays(skyLight: skyLight)
        let activeSpace = skyLight.activeSpaceID()
        let axTrusted = AXIsProcessTrusted()
        let screenOK = CGPreflightScreenCaptureAccess()
        let clients = activityRegistry.listActiveClients()
        let stagedCount = await workspace.listStagedWindows().count

        let httpHealthy: Bool
        if let direct = inProcessHTTPHealthy {
            httpHealthy = direct
        } else if let port = httpPort, port > 0 {
            httpHealthy = await probeHTTPHealth(host: httpHost, port: port)
        } else {
            httpHealthy = false
        }

        return BridgeStatusSnapshot(
            bridgeVersion: BridgeMultiplexer.bridgeVersion,
            cuaBin: cuaBin,
            cuaExecutable: cuaExists,
            cuaVersion: cuaVersion,
            bridgeAXTrusted: axTrusted,
            bridgeScreenRecording: screenOK,
            remoteTokenSupported: skyLight.supportsRemoteToken,
            spaceEnumSupported: skyLight.supportsSpaceEnumeration,
            activeSpaceID: activeSpace,
            displays: displays,
            httpHost: httpHost,
            httpPort: httpPort,
            httpHealthy: httpHealthy,
            cuaExistingProfileGranted: existingProfileGranted,
            activeClients: clients,
            stagedWindowCount: stagedCount
        )
    }

    /// 稼働中 `cua-driver` デーモンに `--grant existing-profile` が付与されているか判定する
    public static func detectExistingProfileGranted(cuaBin: String) async -> Bool {
        let binName = URL(fileURLWithPath: cuaBin).lastPathComponent.lowercased()
        guard binName.contains("cua") else {
            return false
        }
        return await Task.detached(priority: .utility) {
            guard let statusOut = runCommandOutput(executablePath: cuaBin, arguments: ["status"]) else {
                return false
            }
            if statusOut.contains("existing-profile") {
                return true
            }
            guard let pid = parseDaemonPID(fromStatusOutput: statusOut) else {
                return false
            }
            guard let psArgs = runCommandOutput(executablePath: "/bin/ps", arguments: ["-o", "args=", "-p", "\(pid)"]) else {
                return false
            }
            return commandLineGrantsExistingProfile(psArgs)
        }.value
    }

    public static func parseDaemonPID(fromStatusOutput output: String) -> Int32? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("pid:") {
                let value = line.dropFirst(4).trimmingCharacters(in: .whitespacesAndNewlines)
                if let pid = Int32(value), pid > 0 {
                    return pid
                }
            }
        }
        return nil
    }

    public static func commandLineGrantsExistingProfile(_ commandLine: String) -> Bool {
        let tokens = commandLine.split(whereSeparator: \.isWhitespace).map(String.init)
        for (idx, token) in tokens.enumerated() {
            if token == "--dangerously-bypass-approvals" || token == "--grant=existing-profile" {
                return true
            }
            if token == "--grant", idx + 1 < tokens.count, tokens[idx + 1] == "existing-profile" {
                return true
            }
        }
        return false
    }

    private static func runCommandOutput(executablePath: String, arguments: [String]) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executablePath)
        proc.arguments = arguments
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else {
            return nil
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private static func readCuaVersion(cuaBin: String) async -> String {
        await Task.detached(priority: .utility) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: cuaBin)
            proc.arguments = ["--version"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice
            guard (try? proc.run()) != nil else {
                return "unknown"
            }
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let text = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return text.isEmpty ? "unknown" : text
        }.value
    }

    /// ワイルドカード待受アドレス（`0.0.0.0` / `::`）をローカル接続検証用アドレスへ正規化する
    public static func normalizedProbeHost(_ host: String) -> String {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "0.0.0.0" {
            return "127.0.0.1"
        }
        if trimmed == "::" || trimmed == "[::]" {
            return "[::1]"
        }
        if trimmed.contains(":") && !trimmed.hasPrefix("[") {
            return "[\(trimmed)]"
        }
        return trimmed
    }

    public static func probeHTTPHealth(host: String, port: UInt16) async -> Bool {
        let connectHost = normalizedProbeHost(host)
        guard let url = URL(string: "http://\(connectHost):\(port)/healthz") else {
            return false
        }
        var req = URLRequest(url: url)
        req.timeoutInterval = 0.5
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 0.5
        cfg.timeoutIntervalForResource = 0.8
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (_, resp) = try await session.data(for: req)
            return (resp as? HTTPURLResponse)?.statusCode == 200
        } catch {
            return false
        }
    }
}
