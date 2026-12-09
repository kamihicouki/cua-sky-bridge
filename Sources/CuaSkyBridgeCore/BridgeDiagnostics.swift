import ApplicationServices
import CoreGraphics
import CryptoKit
import Darwin
import Foundation

/// HTTP ブリッジ稼働中プロセスのローカル診断・TCC 権限状態レコード
public struct BridgeRuntimeStatusRecord: Codable, Sendable, Equatable {
    public let pid: Int32
    public let bootTimeSec: Int64
    public let processStartTimeMicros: Int64?
    public let host: String
    public let port: UInt16
    public let bridgeVersion: String
    public let accessibility: Bool
    public let screenRecording: Bool
    public let instanceID: String?
    public let ttlSeconds: TimeInterval?
    public let updatedAt: Date

    public init(
        pid: Int32,
        bootTimeSec: Int64,
        processStartTimeMicros: Int64? = nil,
        host: String,
        port: UInt16,
        bridgeVersion: String,
        accessibility: Bool,
        screenRecording: Bool,
        instanceID: String? = nil,
        ttlSeconds: TimeInterval? = nil,
        updatedAt: Date = Date()
    ) {
        self.pid = pid
        self.bootTimeSec = bootTimeSec
        self.processStartTimeMicros = processStartTimeMicros
        self.host = host
        self.port = port
        self.bridgeVersion = bridgeVersion
        self.accessibility = accessibility
        self.screenRecording = screenRecording
        self.instanceID = instanceID
        self.ttlSeconds = ttlSeconds
        self.updatedAt = updatedAt
    }
}

/// GUI・メニューバー・CLI `doctor` で共有するシステム診断スナップショット
public struct BridgeStatusSnapshot: Sendable, Equatable {
    public let bridgeVersion: String
    public let cuaBin: String
    public let cuaExecutable: Bool
    public let cuaVersion: String
    public let bridgeAXTrusted: Bool
    public let bridgeScreenRecording: Bool
    public let bridgePermissionsSource: String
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
        bridgePermissionsSource: String = "current_process",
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
        self.bridgePermissionsSource = bridgePermissionsSource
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
                "source": .string(bridgePermissionsSource),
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
    private static let runtimeStatusLock = NSLock()

    /// macOS の Darwin モジュールでは `struct flock` が `flock(2)` をシャドウするため `dlsym` 経由で BSD `flock` を呼ぶ
    private static let bsdFlockFn: (@convention(c) (Int32, Int32) -> Int32)? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "flock") else {
            return nil
        }
        return unsafeBitCast(sym, to: (@convention(c) (Int32, Int32) -> Int32).self)
    }()

    private static func bsdFlock(_ fd: Int32, _ operation: Int32) -> Int32 {
        guard let bsdFlockFn else { return -1 }
        return bsdFlockFn(fd, operation)
    }

    private static func withRuntimeStatusFileLock<T>(
        for fileURL: URL,
        createDirectory: Bool,
        _ body: () -> T
    ) -> T {
        runtimeStatusLock.withLock {
            let dir = fileURL.deletingLastPathComponent()
            if createDirectory {
                try? FileManager.default.createDirectory(
                    at: dir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                _ = Darwin.chmod(dir.path, 0o700)
            } else {
                var isDir: ObjCBool = false
                guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else {
                    return body()
                }
            }

            let lockURL = URL(fileURLWithPath: fileURL.path + ".lock")
            let fd = Darwin.open(lockURL.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
            if fd >= 0 {
                _ = Darwin.fchmod(fd, 0o600)
                while bsdFlock(fd, LOCK_EX) != 0 {
                    if errno == EINTR { continue }
                    break
                }
            }
            defer {
                if fd >= 0 {
                    _ = bsdFlock(fd, LOCK_UN)
                    Darwin.close(fd)
                }
            }
            return body()
        }
    }

    public static var defaultRuntimeStatusDirectoryURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cache/cua-sky-bridge/runtime-status", isDirectory: true)
    }

    public static func normalizedBindHost(_ host: String) -> String {
        var trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") && trimmed.count >= 2 {
            trimmed = String(trimmed.dropFirst().dropLast())
        }
        return trimmed.isEmpty ? "127.0.0.1" : trimmed
    }

    private static func candidateBindHosts(forProbeHost host: String) -> [String] {
        let primary = normalizedBindHost(host)
        switch primary {
        case "127.0.0.1", "0.0.0.0":
            return ["127.0.0.1", "0.0.0.0"]
        case "::1", "::":
            return ["::1", "::"]
        case "localhost":
            return ["localhost", "127.0.0.1", "0.0.0.0", "::1", "::"]
        default:
            return primary.contains(":") ? [primary, "::"] : [primary, "0.0.0.0"]
        }
    }

    public static func runtimeStatusFileURL(
        host: String,
        port: UInt16,
        in directory: URL = defaultRuntimeStatusDirectoryURL
    ) -> URL {
        let key = "\(normalizedBindHost(host)):\(port)"
        let digest = SHA256.hash(data: Data(key.utf8))
        let hex = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent("\(hex).json")
    }

    public static func systemBootTimeSeconds() -> Int64 {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        if sysctl(&mib, u_int(mib.count), &tv, &size, nil, 0) == 0 {
            return Int64(tv.tv_sec)
        }
        return 0
    }

    /// 指定 PID（同一 UID 所有）のプロセス開始時刻（マイクロ秒）を取得する（PID 再利用の識別用）
    public static func processStartTimeMicros(forPID pid: Int32) -> Int64? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size, info.pbi_uid == getuid() else {
            return nil
        }
        return Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec)
    }

    public static func writeRuntimeStatus(
        host: String,
        port: UInt16,
        accessibility: Bool = AXIsProcessTrusted(),
        screenRecording: Bool = CGPreflightScreenCaptureAccess(),
        pid: Int32 = getpid(),
        bootTimeSec: Int64? = nil,
        processStartTimeMicros: Int64? = nil,
        instanceID: String? = nil,
        ttlSeconds: TimeInterval = 180.0,
        updatedAt: Date = Date(),
        in directory: URL = defaultRuntimeStatusDirectoryURL,
        shouldWrite: (() -> Bool)? = nil
    ) {
        let fileURL = runtimeStatusFileURL(host: host, port: port, in: directory)
        let resolvedStart = processStartTimeMicros ?? Self.processStartTimeMicros(forPID: pid)
        let record = BridgeRuntimeStatusRecord(
            pid: pid,
            bootTimeSec: bootTimeSec ?? systemBootTimeSeconds(),
            processStartTimeMicros: resolvedStart,
            host: host,
            port: port,
            bridgeVersion: BridgeMultiplexer.bridgeVersion,
            accessibility: accessibility,
            screenRecording: screenRecording,
            instanceID: instanceID,
            ttlSeconds: max(1.0, ttlSeconds),
            updatedAt: updatedAt
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(record) else { return }

        withRuntimeStatusFileLock(for: fileURL, createDirectory: true) {
            if let shouldWrite, !shouldWrite() {
                return
            }
            let tmpURL = directory.appendingPathComponent(".\(fileURL.lastPathComponent).tmp.\(UUID().uuidString)")
            do {
                try data.write(to: tmpURL, options: .atomic)
                _ = Darwin.chmod(tmpURL.path, 0o600)
                if Darwin.rename(tmpURL.path, fileURL.path) != 0 {
                    try? FileManager.default.removeItem(at: tmpURL)
                }
            } catch {
                try? FileManager.default.removeItem(at: tmpURL)
            }
        }
    }

    public static func removeRuntimeStatusIfOwned(
        host: String,
        port: UInt16,
        pid: Int32 = getpid(),
        instanceID: String? = nil,
        in directory: URL = defaultRuntimeStatusDirectoryURL
    ) {
        let fileURL = runtimeStatusFileURL(host: host, port: port, in: directory)
        withRuntimeStatusFileLock(for: fileURL, createDirectory: false) {
            var st = stat()
            guard Darwin.lstat(fileURL.path, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG,
                  st.st_uid == getuid(),
                  let data = try? Data(contentsOf: fileURL)
            else {
                return
            }
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            guard let record = try? decoder.decode(BridgeRuntimeStatusRecord.self, from: data),
                  record.pid == pid,
                  record.bootTimeSec == systemBootTimeSeconds()
            else {
                return
            }
            if let expectedStart = record.processStartTimeMicros {
                guard Self.processStartTimeMicros(forPID: pid) == expectedStart else { return }
            }
            if let instanceID {
                guard record.instanceID == instanceID else { return }
            }
            try? FileManager.default.removeItem(at: fileURL)
        }
    }

    public static func readLiveRuntimeStatus(
        host: String,
        port: UInt16,
        now: Date = Date(),
        in directory: URL = defaultRuntimeStatusDirectoryURL
    ) -> BridgeRuntimeStatusRecord? {
        let candidates = candidateBindHosts(forProbeHost: host)
        return runtimeStatusLock.withLock {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let currentBootTime = systemBootTimeSeconds()
            let currentUID = getuid()

            for candidate in candidates {
                let fileURL = runtimeStatusFileURL(host: candidate, port: port, in: directory)
                var st = stat()
                guard Darwin.lstat(fileURL.path, &st) == 0,
                      (st.st_mode & S_IFMT) == S_IFREG,
                      st.st_uid == currentUID,
                      let data = try? Data(contentsOf: fileURL),
                      let record = try? decoder.decode(BridgeRuntimeStatusRecord.self, from: data),
                      record.port == port,
                      normalizedBindHost(record.host) == candidate,
                      record.bootTimeSec == currentBootTime,
                      record.pid > 0,
                      (Darwin.kill(record.pid, 0) == 0 || errno == EPERM),
                      let expectedStart = record.processStartTimeMicros,
                      let actualStart = Self.processStartTimeMicros(forPID: record.pid),
                      actualStart == expectedStart,
                      now.timeIntervalSince(record.updatedAt) <= max(1.0, record.ttlSeconds ?? 180.0),
                      record.updatedAt <= now.addingTimeInterval(60.0)
                else {
                    continue
                }
                return record
            }
            return nil
        }
    }

    public static func collect(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16? = nil,
        inProcessHTTPHealthy: Bool? = nil,
        cachedCuaVersion: String? = nil,
        cachedExistingProfileGranted: Bool? = nil,
        skyLight: SkyLightBridge = .shared,
        activityRegistry: ClientActivityRegistry = .shared,
        workspace: WorkspaceSessionService = .shared,
        runtimeStatusDirectoryURL: URL? = BridgeDiagnostics.defaultRuntimeStatusDirectoryURL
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
        var axTrusted = AXIsProcessTrusted()
        var screenOK = CGPreflightScreenCaptureAccess()
        var permissionsSource = "current_process"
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

        if httpHealthy,
           inProcessHTTPHealthy == nil,
           let port = httpPort,
           port > 0,
           let statusDir = runtimeStatusDirectoryURL,
           let live = readLiveRuntimeStatus(host: httpHost, port: port, in: statusDir)
        {
            axTrusted = live.accessibility
            screenOK = live.screenRecording
            permissionsSource = "http_bridge_process"
        }

        return BridgeStatusSnapshot(
            bridgeVersion: BridgeMultiplexer.bridgeVersion,
            cuaBin: cuaBin,
            cuaExecutable: cuaExists,
            cuaVersion: cuaVersion,
            bridgeAXTrusted: axTrusted,
            bridgeScreenRecording: screenOK,
            bridgePermissionsSource: permissionsSource,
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
        req.timeoutInterval = 2.5
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2.5
        cfg.timeoutIntervalForResource = 3.0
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
