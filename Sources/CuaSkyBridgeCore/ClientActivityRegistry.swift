import Darwin
import Foundation

/// CuaDriver を利用中（stdio または HTTP）の MCP クライアント接続情報
public struct ClientConnectionInfo: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let transport: String
    public let ownerPID: Int32
    public let parentProcessName: String?
    public let clientKey: String
    public let clientName: String
    public let clientVersion: String?
    public let userAgent: String?
    public let remoteAddress: String?
    public let connectedAt: Date
    public let lastActivityAt: Date
    public let lastToolName: String?
    public let activeToolName: String?
    public let activeCalls: [String: String]
    public let idleTimeoutSec: TimeInterval?
    public let requestCount: Int
    public let bootTimeSec: Int64

    public init(
        id: String,
        transport: String,
        ownerPID: Int32,
        parentProcessName: String? = nil,
        clientKey: String? = nil,
        clientName: String,
        clientVersion: String? = nil,
        userAgent: String? = nil,
        remoteAddress: String? = nil,
        connectedAt: Date,
        lastActivityAt: Date,
        lastToolName: String? = nil,
        activeToolName: String? = nil,
        activeCalls: [String: String] = [:],
        idleTimeoutSec: TimeInterval? = nil,
        requestCount: Int = 0,
        bootTimeSec: Int64
    ) {
        self.id = id
        self.transport = transport
        self.ownerPID = ownerPID
        self.parentProcessName = parentProcessName
        self.clientKey = clientKey ?? Self.fallbackVerifiedKey(
            transport: transport,
            parentProcessName: parentProcessName,
            ownerPID: ownerPID
        )
        self.clientName = clientName
        self.clientVersion = clientVersion
        self.userAgent = userAgent
        self.remoteAddress = remoteAddress
        self.connectedAt = connectedAt
        self.lastActivityAt = lastActivityAt
        self.lastToolName = lastToolName
        self.activeToolName = activeToolName
        self.activeCalls = activeCalls
        self.idleTimeoutSec = idleTimeoutSec
        self.requestCount = requestCount
        self.bootTimeSec = bootTimeSec
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        transport = try c.decode(String.self, forKey: .transport)
        ownerPID = try c.decode(Int32.self, forKey: .ownerPID)
        parentProcessName = try c.decodeIfPresent(String.self, forKey: .parentProcessName)
        clientName = try c.decode(String.self, forKey: .clientName)
        clientVersion = try c.decodeIfPresent(String.self, forKey: .clientVersion)
        userAgent = try c.decodeIfPresent(String.self, forKey: .userAgent)
        remoteAddress = try c.decodeIfPresent(String.self, forKey: .remoteAddress)
        clientKey = try c.decodeIfPresent(String.self, forKey: .clientKey)
            ?? Self.fallbackVerifiedKey(
                transport: transport,
                parentProcessName: parentProcessName,
                ownerPID: ownerPID
            )
        connectedAt = try c.decode(Date.self, forKey: .connectedAt)
        lastActivityAt = try c.decode(Date.self, forKey: .lastActivityAt)
        lastToolName = try c.decodeIfPresent(String.self, forKey: .lastToolName)
        activeToolName = try c.decodeIfPresent(String.self, forKey: .activeToolName)
        activeCalls = try c.decodeIfPresent([String: String].self, forKey: .activeCalls) ?? [:]
        idleTimeoutSec = try c.decodeIfPresent(TimeInterval.self, forKey: .idleTimeoutSec)
        requestCount = try c.decode(Int.self, forKey: .requestCount)
        bootTimeSec = try c.decode(Int64.self, forKey: .bootTimeSec)
    }

    static func fallbackVerifiedKey(
        transport: String,
        parentProcessName: String?,
        ownerPID: Int32
    ) -> String {
        if transport == "http" {
            return AccessControlService.sharedHTTPTokenClientKey
        }
        return AccessControlService.makeVerifiedStdioClientKey(
            parentProcessName: parentProcessName,
            parentPID: ownerPID
        )
    }

    func updating(
        clientKey: String? = nil,
        clientName: String? = nil,
        clientVersion: String? = nil,
        lastActivityAt: Date,
        lastToolName: String? = nil,
        activeToolName: String?? = nil,
        activeCalls: [String: String]? = nil,
        requestCountDelta: Int = 0
    ) -> ClientConnectionInfo {
        ClientConnectionInfo(
            id: id,
            transport: transport,
            ownerPID: ownerPID,
            parentProcessName: parentProcessName,
            clientKey: clientKey ?? self.clientKey,
            clientName: clientName ?? self.clientName,
            clientVersion: clientVersion ?? self.clientVersion,
            userAgent: userAgent,
            remoteAddress: remoteAddress,
            connectedAt: connectedAt,
            lastActivityAt: lastActivityAt,
            lastToolName: lastToolName ?? self.lastToolName,
            activeToolName: activeToolName ?? self.activeToolName,
            activeCalls: activeCalls ?? self.activeCalls,
            idleTimeoutSec: idleTimeoutSec,
            requestCount: requestCount + requestCountDelta,
            bootTimeSec: bootTimeSec
        )
    }

    public func toJSON() -> JSONValue {
        let iso = ISO8601DateFormatter()
        var obj: [String: JSONValue] = [
            "id": .string(id),
            "transport": .string(transport),
            "owner_pid": .int(Int64(ownerPID)),
            "client_key": .string(clientKey),
            "client_name": .string(clientName),
            "connected_at": .string(iso.string(from: connectedAt)),
            "last_activity_at": .string(iso.string(from: lastActivityAt)),
            "request_count": .int(Int64(requestCount)),
            "boot_time_sec": .int(bootTimeSec),
        ]
        if let parentProcessName { obj["parent_process_name"] = .string(parentProcessName) }
        if let clientVersion { obj["client_version"] = .string(clientVersion) }
        if let userAgent { obj["user_agent"] = .string(userAgent) }
        if let remoteAddress { obj["remote_address"] = .string(remoteAddress) }
        if let lastToolName { obj["last_tool_name"] = .string(lastToolName) }
        if let activeToolName { obj["active_tool_name"] = .string(activeToolName) }
        if let idleTimeoutSec { obj["idle_timeout_sec"] = .double(idleTimeoutSec) }
        return .object(obj)
    }

    /// 経過時間とツール利用状態の人間向け簡潔表現を返す
    public func statusSummary(now: Date = Date()) -> String {
        let elapsed = max(0, Int(now.timeIntervalSince(lastActivityAt)))
        let age: String
        if elapsed < 5 {
            age = "今"
        } else if elapsed < 60 {
            age = "\(elapsed)秒前"
        } else if elapsed < 3600 {
            age = "\(elapsed / 60)分前"
        } else {
            age = "\(elapsed / 3600)時間前"
        }
        if let activeToolName, !activeToolName.isEmpty {
            let extra = activeCalls.count > 1 ? " 他\(activeCalls.count - 1)件" : ""
            return "⚡ 実行中: \(activeToolName)\(extra)（累計 \(requestCount)回）"
        }
        if let lastToolName, !lastToolName.isEmpty {
            return "最終: \(lastToolName)（\(age)・\(requestCount)回）"
        }
        return "接続待機中（\(age)・\(requestCount)回）"
    }
}

@_silgen_name("proc_name")
private func c_proc_name(_ pid: Int32, _ buffer: UnsafeMutableRawPointer, _ buffersize: UInt32) -> Int32

/// 全ブリッジプロセス（stdio / HTTP）間で接続中クライアントとツール実行状況を共有するレジストリ
/// `WorkspaceSessionService` と同じくプロセス内 NSLock + プロセス間 `fcntl(F_SETLKW)` で排他制御し、
/// 死亡した PID・再起動前の記録・期限切れ HTTP セッションを自動除外する。
public final class ClientActivityRegistry: @unchecked Sendable {
    public static let shared = ClientActivityRegistry()

    private final class StateLockRegistry: @unchecked Sendable {
        static let shared = StateLockRegistry()
        private let guardLock = NSLock()
        private var locks: [String: NSLock] = [:]

        func lock(forPath path: String) -> NSLock {
            guardLock.withLock {
                if let existing = locks[path] {
                    return existing
                }
                let created = NSLock()
                locks[path] = created
                return created
            }
        }
    }

    private let stateFileURL: URL
    private let lockFileURL: URL
    private let currentBootTimeSec: Int64
    private let inProcessLock: NSLock

    public init(stateFileURL: URL? = nil, currentBootTimeSec: Int64? = nil) {
        if let stateFileURL {
            self.stateFileURL = stateFileURL
        } else {
            let cacheRoot = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
            self.stateFileURL = cacheRoot.appendingPathComponent("active_clients.json")
        }
        let resolvedPath = self.stateFileURL.standardizedFileURL.path
        self.lockFileURL = self.stateFileURL.appendingPathExtension("lock")
        self.currentBootTimeSec = currentBootTimeSec ?? Self.readSystemBootTimeSec()
        self.inProcessLock = StateLockRegistry.shared.lock(forPath: resolvedPath)
    }

    /// 新しい MCP クライアントセッションを登録する
    public func register(
        sessionID: String,
        transport: String,
        ownerPID: Int32 = getpid(),
        parentProcessName: String? = nil,
        clientKey: String? = nil,
        clientName: String,
        clientVersion: String? = nil,
        userAgent: String? = nil,
        remoteAddress: String? = nil,
        idleTimeoutSec: TimeInterval? = nil,
        now: Date = Date()
    ) {
        let resolvedClientName = Self.sanitize(clientName) ?? transport
        let resolvedKey = clientKey ?? ClientConnectionInfo.fallbackVerifiedKey(
            transport: transport,
            parentProcessName: parentProcessName,
            ownerPID: ownerPID
        )
        let entry = ClientConnectionInfo(
            id: sessionID,
            transport: transport,
            ownerPID: ownerPID,
            parentProcessName: Self.sanitize(parentProcessName),
            clientKey: resolvedKey,
            clientName: resolvedClientName,
            clientVersion: Self.sanitize(clientVersion, maxLength: 40),
            userAgent: Self.sanitize(userAgent),
            remoteAddress: Self.sanitize(remoteAddress, maxLength: 64),
            connectedAt: now,
            lastActivityAt: now,
            lastToolName: nil,
            activeToolName: nil,
            idleTimeoutSec: idleTimeoutSec,
            requestCount: 0,
            bootTimeSec: currentBootTimeSec
        )

        withExclusiveFileLock {
            var map = readAndPruneLocked(now: now)
            map[sessionID] = entry
            writeLocked(map)
        }
    }

    /// `initialize` リクエストで得られた `clientInfo` を反映する
    public func updateClientInfo(
        sessionID: String,
        clientName: String?,
        clientVersion: String?,
        now: Date = Date()
    ) {
        withExclusiveFileLock {
            var map = readAndPruneLocked(now: now)
            guard let existing = map[sessionID] else { return }
            let cleanInfoName = Self.sanitize(clientName)
            let isGenericInfoName = AccessControlService.isGenericClientName(cleanInfoName)
            let resolvedName = isGenericInfoName ? existing.clientName : (cleanInfoName ?? existing.clientName)
            let resolvedVer = Self.sanitize(clientVersion, maxLength: 40) ?? existing.clientVersion
            // 自己申告名で検証済みの clientKey を変更しない
            map[sessionID] = existing.updating(
                clientKey: existing.clientKey,
                clientName: resolvedName,
                clientVersion: resolvedVer,
                lastActivityAt: now,
                requestCountDelta: 1
            )
            writeLocked(map)
        }
    }

    /// ツール実行開始を記録する（並行実行をコール ID ごとに追跡）
    public func recordToolStart(
        sessionID: String,
        toolName: String,
        callID: String = UUID().uuidString,
        now: Date = Date()
    ) {
        let cleanTool = Self.sanitize(toolName) ?? toolName
        withExclusiveFileLock {
            var map = readAndPruneLocked(now: now)
            guard let existing = map[sessionID] else { return }
            var calls = existing.activeCalls
            calls[callID] = cleanTool
            map[sessionID] = existing.updating(
                lastActivityAt: now,
                activeToolName: .some(cleanTool),
                activeCalls: calls,
                requestCountDelta: 1
            )
            writeLocked(map)
        }
    }

    /// ツール実行終了を記録する（他の並行呼び出しが残っている間は実行中状態を維持）
    public func recordToolFinish(
        sessionID: String,
        toolName: String,
        callID: String? = nil,
        now: Date = Date()
    ) {
        let cleanTool = Self.sanitize(toolName) ?? toolName
        withExclusiveFileLock {
            var map = readAndPruneLocked(now: now)
            guard let existing = map[sessionID] else { return }
            var calls = existing.activeCalls
            if let callID {
                calls.removeValue(forKey: callID)
            } else if let matched = calls.first(where: { $0.value == cleanTool })?.key {
                calls.removeValue(forKey: matched)
            }
            let remainingActive = calls.values.sorted().last
            map[sessionID] = existing.updating(
                lastActivityAt: now,
                lastToolName: cleanTool,
                activeToolName: .some(remainingActive),
                activeCalls: calls
            )
            writeLocked(map)
        }
    }

    /// ツール呼び出し以外の JSON-RPC メッセージのアクティビティを記録する
    public func recordActivity(
        sessionID: String,
        now: Date = Date()
    ) {
        withExclusiveFileLock {
            var map = readAndPruneLocked(now: now)
            guard let existing = map[sessionID] else { return }
            map[sessionID] = existing.updating(
                lastActivityAt: now,
                requestCountDelta: 1
            )
            writeLocked(map)
        }
    }

    /// 単一セッションを登録解除する
    public func unregister(sessionID: String, now: Date = Date()) {
        withExclusiveFileLock {
            let raw = readRawWithoutLock() ?? [:]
            var map = filterLiveEntries(raw, now: now, httpIdleTimeout: nil)
            let removedDirectly = map.removeValue(forKey: sessionID) != nil
            if removedDirectly || map.count != raw.count {
                writeLocked(map)
            }
        }
    }

    /// 指定プロセスが所有するすべてのセッションを登録解除する
    public func unregisterAll(ownerPID: Int32, now: Date = Date()) {
        withExclusiveFileLock {
            let raw = readRawWithoutLock() ?? [:]
            let filtered = filterLiveEntries(raw, now: now, httpIdleTimeout: nil)
                .filter { $0.value.ownerPID != ownerPID }
            if filtered.count != raw.count {
                writeLocked(filtered)
            }
        }
    }

    /// 現在有効な接続クライアント一覧を取得する（ロック最小化・生存プロセス確認付き）
    public func listActiveClients(
        now: Date = Date(),
        httpIdleTimeout: TimeInterval? = nil
    ) -> [ClientConnectionInfo] {
        guard let rawMap = readRawWithoutLock() else {
            return []
        }

        let live = filterLiveEntries(rawMap, now: now, httpIdleTimeout: httpIdleTimeout)
        if live.count != rawMap.count {
            // 死亡済み PID や期限切れレコードが見つかった場合のみ排他ロックを取って掃除する
            withExclusiveFileLock {
                let latestRaw = readRawWithoutLock() ?? [:]
                let pruned = filterLiveEntries(latestRaw, now: Date(), httpIdleTimeout: httpIdleTimeout)
                if pruned.count != latestRaw.count {
                    writeLocked(pruned)
                }
            }
        }

        return live.values.sorted { lhs, rhs in
            let lActive = lhs.activeToolName != nil
            let rActive = rhs.activeToolName != nil
            if lActive != rActive {
                return lActive && !rActive
            }
            if lhs.lastActivityAt != rhs.lastActivityAt {
                return lhs.lastActivityAt > rhs.lastActivityAt
            }
            return lhs.id < rhs.id
        }
    }

    // MARK: - Helpers

    /// 指定 PID のプロセス名をサブプロセス起動なしで取得する
    public static func processName(for pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: 256)
        let len = buf.withUnsafeMutableBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return 0 }
            return c_proc_name(pid, base, UInt32(raw.count))
        }
        guard len > 0 else { return nil }
        let count = Int(min(len, Int32(buf.count)))
        let name = String(decoding: buf.prefix(count), as: UTF8.self)
            .trimmingCharacters(in: .controlCharacters.union(.whitespacesAndNewlines))
        return name.isEmpty ? nil : name
    }

    /// 制御文字を除去して最大長で丸めた安全な文字列を返す
    public static func sanitize(_ raw: String?, maxLength: Int = 80) -> String? {
        guard let raw else { return nil }
        let scalars = raw.unicodeScalars.map { scalar -> Character in
            if CharacterSet.controlCharacters.contains(scalar) {
                return " "
            }
            return Character(scalar)
        }
        let collapsed = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !collapsed.isEmpty else { return nil }
        if collapsed.count <= maxLength {
            return collapsed
        }
        return String(collapsed.prefix(maxLength))
    }

    private func filterLiveEntries(
        _ rawMap: [String: ClientConnectionInfo],
        now: Date,
        httpIdleTimeout: TimeInterval?
    ) -> [String: ClientConnectionInfo] {
        var result: [String: ClientConnectionInfo] = [:]
        for (key, entry) in rawMap {
            guard entry.bootTimeSec == currentBootTimeSec else { continue }
            guard Self.isProcessAlive(pid: entry.ownerPID) else { continue }
            let effectiveTimeout = httpIdleTimeout ?? entry.idleTimeoutSec ?? 360
            if entry.transport == "http",
               entry.activeToolName == nil,
               entry.activeCalls.isEmpty,
               now.timeIntervalSince(entry.lastActivityAt) > effectiveTimeout
            {
                continue
            }
            result[key] = entry
        }
        return result
    }

    private func readAndPruneLocked(now: Date) -> [String: ClientConnectionInfo] {
        let rawMap = readRawWithoutLock() ?? [:]
        return filterLiveEntries(rawMap, now: now, httpIdleTimeout: nil)
    }

    private func readRawWithoutLock() -> [String: ClientConnectionInfo]? {
        guard let data = try? Data(contentsOf: stateFileURL) else {
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode([String: ClientConnectionInfo].self, from: data)
    }

    private func writeLocked(_ map: [String: ClientConnectionInfo]) {
        let dir = stateFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(map) else { return }
        try? data.write(to: stateFileURL, options: .atomic)
        Darwin.chmod(stateFileURL.path, 0o600)
    }

    private func withExclusiveFileLock(_ body: () -> Void) {
        inProcessLock.lock()
        defer { inProcessLock.unlock() }

        let dir = lockFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = Darwin.open(lockFileURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else {
            body()
            return
        }
        defer { Darwin.close(fd) }

        var lock = Darwin.flock()
        lock.l_type = Int16(F_WRLCK)
        lock.l_whence = Int16(SEEK_SET)
        lock.l_start = 0
        lock.l_len = 0
        while fcntl(fd, F_SETLKW, &lock) != 0 {
            if errno != EINTR { break }
        }
        defer {
            var unlock = Darwin.flock()
            unlock.l_type = Int16(F_UNLCK)
            unlock.l_whence = Int16(SEEK_SET)
            unlock.l_start = 0
            unlock.l_len = 0
            _ = fcntl(fd, F_SETLKW, &unlock)
        }

        body()
    }

    private static func isProcessAlive(pid: Int32) -> Bool {
        guard pid > 0 else { return false }
        if Darwin.kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }

    private static func readSystemBootTimeSec() -> Int64 {
        var tv = timeval()
        var size = MemoryLayout<timeval>.stride
        var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
        if sysctl(&mib, 2, &tv, &size, nil, 0) == 0 {
            return Int64(tv.tv_sec)
        }
        return 0
    }
}
