import Darwin
import Foundation

/// Bearer トークンファイルの検証と定数時間比較を行うセキュリティユーティリティ
public enum BearerAuth {
    public enum TokenFileError: Error, CustomStringConvertible, Sendable {
        case invalidFile(String)
        case invalidPermissions(String)
        case invalidFormat(String)

        public var description: String {
            switch self {
            case .invalidFile(let m), .invalidPermissions(let m), .invalidFormat(let m):
                return m
            }
        }
    }

    /// トークンファイルの所有者・パーミッション (0600)・文字種を検証して読み込む
    public static func loadValidatedToken(atPath path: String) throws -> String {
        var st = stat()
        guard lstat(path, &st) == 0 else {
            throw TokenFileError.invalidFile("トークンファイルを開けません: \(path)")
        }
        // シンボリックリンクは拒否し通常ファイルのみ許可する
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw TokenFileError.invalidFile("トークンファイルは通常ファイルである必要があります")
        }
        guard st.st_uid == getuid() else {
            throw TokenFileError.invalidPermissions("トークンファイルの所有者が一致しません")
        }
        guard (st.st_mode & 0o777) == 0o600 else {
            throw TokenFileError.invalidPermissions("トークンファイルの権限は 0600 が必要です")
        }
        let raw = try String(contentsOfFile: path, encoding: .ascii)
        let token = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isValidTokenFormat(token) else {
            throw TokenFileError.invalidFormat("Bearer トークンの形式が不正です（32〜512文字の英数字/-/_）")
        }
        return token
    }

    public static func isValidTokenFormat(_ token: String) -> Bool {
        guard token.count >= 32, token.count <= 512 else { return false }
        for scalar in token.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 48 && v <= 57) // 0-9
                || (v >= 65 && v <= 90) // A-Z
                || (v >= 97 && v <= 122) // a-z
                || v == 45 // -
                || v == 95 // _
            if !ok { return false }
        }
        return true
    }

    /// タイミング攻撃を防ぐ定数時間比較
    public static func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        var diff: UInt8 = ab.count == bb.count ? 0 : 1
        let maxLen = max(ab.count, bb.count)
        for i in 0..<maxLen {
            let lhs: UInt8 = i < ab.count ? ab[i] : 0
            let rhs: UInt8 = i < bb.count ? bb[i] : 0
            diff |= (lhs ^ rhs)
        }
        return diff == 0
    }
}

/// セッション管理付き Streamable HTTP + Bearer 認証 MCP サーバー
/// ブロッキングソケットの recv/send は専用の concurrent DispatchQueue で実行し、
/// Swift Concurrency の協調スレッドプールを占有しない設計にしている。
public final class HTTPBridgeServer: @unchecked Sendable {
    private struct SessionEntry {
        let multiplexer: BridgeMultiplexer
        let clientKey: String
        let tokenID: String?
        let displayName: String
        let remoteAddress: String
        var lastUsed: Date
        var inFlightCount: Int
    }

    private actor SessionStore {
        private var sessions: [String: SessionEntry] = [:]
        private let cuaBin: String
        private let cuaArgs: [String]
        private let maxSessions: Int
        private let idleTTL: TimeInterval
        private let pruneInterval: TimeInterval
        private let offSpaceAX: OffSpaceAXService
        private let workspace: WorkspaceSessionService
        private let activityRegistry: ClientActivityRegistry
        private let accessControl: AccessControlService
        private let auditLog: AuditLogStore

        init(
            cuaBin: String,
            cuaArgs: [String],
            offSpaceAX: OffSpaceAXService = .shared,
            workspace: WorkspaceSessionService = .shared,
            activityRegistry: ClientActivityRegistry = .shared,
            accessControl: AccessControlService = .shared,
            auditLog: AuditLogStore = .shared,
            maxSessions: Int = 12,
            idleTTL: TimeInterval = 300,
            pruneInterval: TimeInterval = 60
        ) {
            self.cuaBin = cuaBin
            self.cuaArgs = cuaArgs
            self.offSpaceAX = offSpaceAX
            self.workspace = workspace
            self.activityRegistry = activityRegistry
            self.accessControl = accessControl
            self.auditLog = auditLog
            self.maxSessions = maxSessions
            self.idleTTL = idleTTL
            self.pruneInterval = pruneInterval
        }

        enum CreateSessionResult {
            case created(id: String, multiplexer: BridgeMultiplexer)
            case capacityExhausted
        }

        func createSession(
            clientKey: String,
            tokenID: String?,
            displayName: String,
            userAgent: String?,
            remoteAddress: String
        ) async -> CreateSessionResult {
            await pruneExpired()
            if sessions.count >= maxSessions {
                guard let oldestIdle = sessions.filter({ $0.value.inFlightCount == 0 }).min(by: { $0.value.lastUsed < $1.value.lastUsed }) else {
                    return .capacityExhausted
                }
                let evicted = sessions.removeValue(forKey: oldestIdle.key)
                activityRegistry.unregister(sessionID: "http-\(oldestIdle.key)")
                await evicted?.multiplexer.close()
            }
            let sid = UUID().uuidString.lowercased()
            let registryID = "http-\(sid)"
            let upstream = UpstreamProcessSession(
                executablePath: cuaBin,
                arguments: cuaArgs,
                isPausedChecker: { [accessControl] in
                    accessControl.currentState().globalExecutionMode == .paused
                }
            )
            let mux = BridgeMultiplexer(
                upstream: upstream,
                offSpaceAX: offSpaceAX,
                workspace: workspace,
                sessionID: registryID,
                transport: "http",
                initialClientKey: clientKey,
                initialClientName: displayName,
                initialUserAgent: userAgent,
                initialRemoteAddress: remoteAddress,
                activityRegistry: activityRegistry,
                accessControl: accessControl,
                auditLog: auditLog
            )
            activityRegistry.register(
                sessionID: registryID,
                transport: "http",
                ownerPID: getpid(),
                clientKey: clientKey,
                clientName: displayName,
                userAgent: userAgent,
                remoteAddress: remoteAddress,
                idleTimeoutSec: idleTTL + pruneInterval + 5
            )
            sessions[sid] = SessionEntry(
                multiplexer: mux,
                clientKey: clientKey,
                tokenID: tokenID,
                displayName: displayName,
                remoteAddress: remoteAddress,
                lastUsed: Date(),
                inFlightCount: 1
            )
            return .created(id: sid, multiplexer: mux)
        }

        func sessionClientKey(for sessionID: String) -> String? {
            let sid = sessionID.hasPrefix("http-") ? String(sessionID.dropFirst(5)) : sessionID
            return sessions[sid]?.clientKey
        }

        func beginRequest(for sessionID: String) -> (multiplexer: BridgeMultiplexer, clientKey: String, displayName: String, remoteAddress: String)? {
            guard var entry = sessions[sessionID] else { return nil }
            entry.lastUsed = Date()
            entry.inFlightCount += 1
            sessions[sessionID] = entry
            return (entry.multiplexer, entry.clientKey, entry.displayName, entry.remoteAddress)
        }

        func endRequest(for sessionID: String) {
            guard var entry = sessions[sessionID] else { return }
            entry.inFlightCount = max(0, entry.inFlightCount - 1)
            entry.lastUsed = Date()
            sessions[sessionID] = entry
        }

        func removeSession(_ sessionID: String) async -> Bool {
            let sid = sessionID.hasPrefix("http-") ? String(sessionID.dropFirst(5)) : sessionID
            guard let removed = sessions.removeValue(forKey: sid) else {
                activityRegistry.unregister(sessionID: "http-\(sid)")
                return false
            }
            activityRegistry.unregister(sessionID: "http-\(sid)")
            removed.multiplexer.cancelInFlight()
            await removed.multiplexer.close()
            return true
        }

        func disconnectClient(clientKey: String) async -> Int {
            let matching = sessions.filter { $0.value.clientKey == clientKey }.map(\.key)
            for sid in matching {
                try? accessControl.requestSessionDisconnect(sessionID: "http-\(sid)")
                _ = await removeSession(sid)
            }
            return matching.count
        }

        func pruneExpired() async {
            let cutoff = Date().addingTimeInterval(-idleTTL)
            let expiredIDs = sessions.filter { id, entry in
                // 管理者切断・ブロック要求は実行中セッションにも即時適用する
                if accessControl.isSessionDisconnected("http-\(id)") {
                    return true
                }
                if let tid = entry.tokenID, !accessControl.isTokenActive(tid) {
                    return true
                }
                if case .denied = accessControl.evaluateConnection(
                    clientKey: entry.clientKey,
                    transport: "http",
                    displayName: entry.displayName,
                    remoteAddress: entry.remoteAddress
                ) {
                    return true
                }
                // アイドルタイムアウト回収のみ実行中リクエストを保護する
                return entry.inFlightCount == 0 && entry.lastUsed < cutoff
            }.map(\.key)
            for id in expiredIDs {
                if let entry = sessions.removeValue(forKey: id) {
                    activityRegistry.unregister(sessionID: "http-\(id)")
                    entry.multiplexer.cancelInFlight()
                    await entry.multiplexer.close()
                }
            }
        }

        func closeAll() async {
            let all = sessions
            sessions.removeAll()
            for (sid, entry) in all {
                activityRegistry.unregister(sessionID: "http-\(sid)")
                await entry.multiplexer.close()
            }
        }

        static func inferClientName(fromUserAgent userAgent: String?) -> String {
            guard let clean = ClientActivityRegistry.sanitize(userAgent), !clean.isEmpty else {
                return "http-client"
            }
            if let token = clean.split(separator: " ").first {
                return String(token)
            }
            return clean
        }
    }

    private let host: String
    private let requestedPort: UInt16
    private let sharedBearerToken: String
    private let store: SessionStore
    private let accessControl: AccessControlService
    private let auditLog: AuditLogStore
    private let pruneInterval: TimeInterval
    private let maxBodyBytes: Int
    private let runtimeStatusDirectoryURL: URL?
    private let instanceID = UUID().uuidString

    private var listenFD: Int32 = -1
    private var acceptQueue: DispatchQueue?
    private var pruneTask: Task<Void, Never>?
    private var stopTask: Task<Void, Never>?
    private let connectionQueue = DispatchQueue(
        label: "io.github.kamihicouki.cua-sky-bridge.conn",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let stateLock = NSLock()
    private var isStopped = false
    public private(set) var boundPort: UInt16 = 0

    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 8766,
        bearerToken: String,
        cuaBin: String,
        cuaArgs: [String] = ["mcp"],
        offSpaceAX: OffSpaceAXService = .shared,
        workspace: WorkspaceSessionService = .shared,
        activityRegistry: ClientActivityRegistry = .shared,
        accessControl: AccessControlService = .shared,
        auditLog: AuditLogStore = .shared,
        maxSessions: Int = 12,
        idleTTL: TimeInterval = 300,
        pruneInterval: TimeInterval = 60,
        maxBodyBytes: Int = 16 * 1024 * 1024,
        runtimeStatusDirectoryURL: URL? = nil
    ) {
        self.host = host
        self.requestedPort = port
        self.sharedBearerToken = bearerToken
        self.accessControl = accessControl
        self.auditLog = auditLog
        self.store = SessionStore(
            cuaBin: cuaBin,
            cuaArgs: cuaArgs,
            offSpaceAX: offSpaceAX,
            workspace: workspace,
            activityRegistry: activityRegistry,
            accessControl: accessControl,
            auditLog: auditLog,
            maxSessions: maxSessions,
            idleTTL: idleTTL,
            pruneInterval: pruneInterval
        )
        self.pruneInterval = pruneInterval
        self.maxBodyBytes = maxBodyBytes
        self.runtimeStatusDirectoryURL = runtimeStatusDirectoryURL
    }

    /// サーバーを起動してリッスンを開始する（ノンブロッキング）
    public func start() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var yes: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = requestedPort.bigEndian
        if inet_pton(AF_INET, host, &addr.sin_addr) != 1 {
            Darwin.close(fd)
            throw NSError(domain: "HTTPBridgeServer", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Invalid IPv4 bind address: \(host)"
            ])
        }

        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        guard Darwin.listen(fd, 64) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        self.boundPort = UInt16(bigEndian: boundAddr.sin_port)
        self.listenFD = fd

        let statusHost = self.host
        let statusPort = self.boundPort
        let statusDir = self.runtimeStatusDirectoryURL
        let ownerInstanceID = self.instanceID
        let statusTTL = max(180.0, self.pruneInterval * 3.0)
        if let statusDir {
            BridgeDiagnostics.writeRuntimeStatus(
                host: statusHost,
                port: statusPort,
                instanceID: ownerInstanceID,
                ttlSeconds: statusTTL,
                in: statusDir
            )
        }

        let queue = DispatchQueue(label: "io.github.kamihicouki.cua-sky-bridge.accept", qos: .userInitiated)
        self.acceptQueue = queue
        queue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }

        let storeRef = store
        let intervalNs = UInt64(max(0.02, pruneInterval) * 1_000_000_000)
        let reaper = Task.detached(priority: .utility) { [weak self] in
            while !Task.isCancelled && self?.shouldStop() == false {
                try? await Task.sleep(nanoseconds: intervalNs)
                if Task.isCancelled || self?.shouldStop() != false { break }
                await storeRef.pruneExpired()
                if Task.isCancelled || self?.shouldStop() != false { break }
                if let statusDir {
                    BridgeDiagnostics.writeRuntimeStatus(
                        host: statusHost,
                        port: statusPort,
                        instanceID: ownerInstanceID,
                        ttlSeconds: statusTTL,
                        in: statusDir,
                        shouldWrite: { [weak self] in self?.shouldStop() == false }
                    )
                }
            }
        }
        stateLock.withLock {
            pruneTask = reaper
        }
    }

    private func ensureStopTask() -> Task<Void, Never> {
        stateLock.withLock {
            if let existing = stopTask {
                return existing
            }
            isStopped = true
            let fd = listenFD
            listenFD = -1
            let reaper = pruneTask
            pruneTask = nil
            let stoppedPort = boundPort
            let statusHost = host
            let statusDir = runtimeStatusDirectoryURL
            let ownerInstanceID = instanceID
            let storeRef = store

            let task = Task {
                // reaper 終了・セッションクローズ・状態ファイル削除を完了してから待受ソケットを解放し、
                // 同ポート後継サーバーへの旧プロセスからの上書き／誤削除を構造的に防ぐ。
                reaper?.cancel()
                _ = await reaper?.value
                await storeRef.closeAll()
                if stoppedPort > 0, let statusDir {
                    BridgeDiagnostics.removeRuntimeStatusIfOwned(
                        host: statusHost,
                        port: stoppedPort,
                        instanceID: ownerInstanceID,
                        in: statusDir
                    )
                }
                if fd >= 0 {
                    Darwin.shutdown(fd, SHUT_RDWR)
                    Darwin.close(fd)
                }
            }
            stopTask = task
            return task
        }
    }

    public func stop() async {
        let task = ensureStopTask()
        await task.value
    }

    /// 指定セッションを即座に強制切断して上流プロセスを終了する（`http-<sid>` / `<sid>` 両対応）
    @discardableResult
    public func disconnectSession(_ sessionIDOrRegistryID: String) async -> Bool {
        guard !sessionIDOrRegistryID.hasPrefix("stdio-") else {
            return false
        }
        let registryID = sessionIDOrRegistryID.hasPrefix("http-")
            ? sessionIDOrRegistryID
            : "http-\(sessionIDOrRegistryID)"
        try? accessControl.requestSessionDisconnect(sessionID: registryID)
        return await store.removeSession(sessionIDOrRegistryID)
    }

    /// 指定クライアントキーの全アクティブ HTTP セッションを即座に強制切断する
    @discardableResult
    public func disconnectClient(clientKey: String) async -> Int {
        await store.disconnectClient(clientKey: clientKey)
    }

    private func shouldStop() -> Bool {
        stateLock.withLock { isStopped }
    }

    private func acceptLoop(listenFD: Int32) {
        while !shouldStop() {
            var clientAddr = sockaddr_storage()
            var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(listenFD, $0, &addrLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            let peerIP = Self.formatSocketAddress(&clientAddr)

            // SIGPIPE でのプロセス終了を防ぐ
            var noSigPipe: Int32 = 1
            Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            // ブロッキングソケットI/Oは GCD の concurrent queue 上で処理し、Swift Concurrency 協調スレッドプールを占有しない
            connectionQueue.async { [weak self] in
                self?.handleConnectionSync(fd: clientFD, peerAddress: peerIP)
            }
        }
    }

    private struct ParsedRequest: Sendable {
        let method: String
        let path: String
        let headers: [(name: String, value: String)]
        let body: Data
        let wantsClose: Bool
        let peerAddress: String?
    }

    private func handleConnectionSync(fd: Int32, peerAddress: String?) {
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 30, tv_usec: 0)
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var buffer = Data()
        while !shouldStop() {
            let parseOutcome = readNextRequest(fd: fd, buffer: &buffer, peerAddress: peerAddress)
            switch parseOutcome {
            case .eof:
                return
            case .error(let status, let payload):
                _ = writeHTTPResponse(fd: fd, status: status, reason: reasonPhrase(status), headers: [("Connection", "close")], body: payload)
                return
            case .request(let req):
                let resp = routeRequestBlocking(req)
                var outHeaders = resp.headers
                if req.wantsClose {
                    outHeaders.append(("Connection", "close"))
                } else {
                    outHeaders.append(("Connection", "keep-alive"))
                }
                let ok = writeHTTPResponse(
                    fd: fd,
                    status: resp.status,
                    reason: reasonPhrase(resp.status),
                    headers: outHeaders,
                    body: resp.body
                )
                if !ok || req.wantsClose {
                    return
                }
            }
        }
    }

    private final class ResponseBox: @unchecked Sendable {
        var value: RoutedResponse?
    }

    private enum FastRouteOutcome: Sendable {
        case respond(RoutedResponse)
        case authenticated(AuthenticatedHTTPClient)
    }

    private func routeRequestBlocking(_ req: ParsedRequest) -> RoutedResponse {
        // 認証・ヘルスチェック・メソッド検証など同期で完結する経路は Task 起動すら省略して高速応答する
        let authClient: AuthenticatedHTTPClient
        switch fastRouteResponse(req) {
        case .respond(let fastResp):
            return fastResp
        case .authenticated(let client):
            authClient = client
        }

        let sem = DispatchSemaphore(value: 0)
        let box = ResponseBox()
        Task.detached(priority: .userInitiated) {
            box.value = await self.routeRequest(req, authClient: authClient)
            sem.signal()
        }
        sem.wait()
        return box.value ?? RoutedResponse(
            status: 500,
            headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
            body: Data(#"{"error":"internal_error"}"#.utf8)
        )
    }

    private func authenticate(_ req: ParsedRequest) -> AuthenticatedHTTPClient? {
        let authHeaders = req.headers.filter { $0.name.lowercased() == "authorization" }
        guard authHeaders.count == 1 else { return nil }
        let raw = authHeaders[0].value
        guard raw.hasPrefix("Bearer ") else { return nil }
        let presented = String(raw.dropFirst("Bearer ".count))
        return accessControl.authenticateBearerToken(presented, sharedBearerToken: sharedBearerToken)
    }

    private func fastRouteResponse(_ req: ParsedRequest) -> FastRouteOutcome {
        if req.path == "/healthz" && req.method == "GET" {
            return .respond(RoutedResponse(
                status: 200,
                headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                body: Data("{\"status\":\"ok\"}\n".utf8)
            ))
        }
        if req.path != "/mcp" {
            return .respond(RoutedResponse(
                status: 404,
                headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                body: Data(#"{"error":"not_found"}"#.utf8)
            ))
        }
        if req.headers.contains(where: { $0.name.lowercased() == "origin" }) {
            return .respond(RoutedResponse(
                status: 403,
                headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                body: Data(#"{"error":"origin_not_allowed"}"#.utf8)
            ))
        }
        guard let authClient = authenticate(req) else {
            return .respond(RoutedResponse(
                status: 401,
                headers: [
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                    ("WWW-Authenticate", #"Bearer realm="cua-mcp""#),
                ],
                body: Data(#"{"error":"unauthorized"}"#.utf8)
            ))
        }
        if req.method == "GET" || (req.method != "POST" && req.method != "DELETE") {
            return .respond(RoutedResponse(
                status: 405,
                headers: [
                    ("Content-Type", "application/json"),
                    ("Allow", "POST, DELETE"),
                    ("Cache-Control", "no-store"),
                ],
                body: Data(#"{"error":"method_not_allowed"}"#.utf8)
            ))
        }
        return .authenticated(authClient)
    }

    private enum ReadOutcome {
        case eof
        case error(Int, Data)
        case request(ParsedRequest)
    }

    private func readNextRequest(fd: Int32, buffer: inout Data, peerAddress: String?) -> ReadOutcome {
        let separator = Data([0x0D, 0x0A, 0x0D, 0x0A])
        var temp = [UInt8](repeating: 0, count: 16384)

        while buffer.range(of: separator) == nil {
            if buffer.count > 64 * 1024 {
                return .error(431, Data(#"{"error":"headers_too_large"}"#.utf8))
            }
            let n = Darwin.recv(fd, &temp, temp.count, 0)
            if n <= 0 {
                return .eof
            }
            buffer.append(temp, count: n)
        }

        guard let headerEndRange = buffer.range(of: separator) else {
            return .eof
        }
        let headerData = buffer.subdata(in: 0..<headerEndRange.lowerBound)
        buffer.removeSubrange(0..<headerEndRange.upperBound)

        guard let headerStr = String(data: headerData, encoding: .isoLatin1) else {
            return .error(400, Data(#"{"error":"invalid_header_encoding"}"#.utf8))
        }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            return .error(400, Data(#"{"error":"empty_request"}"#.utf8))
        }
        let reqParts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard reqParts.count >= 3 else {
            return .error(400, Data(#"{"error":"invalid_request_line"}"#.utf8))
        }

        let method = String(reqParts[0]).uppercased()
        let rawTarget = String(reqParts[1])
        let path = rawTarget.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawTarget
        let httpVersion = String(reqParts[2])

        var headers: [(name: String, value: String)] = []
        var transferEncodingPresent = false
        var contentLengths: [String] = []
        var connectionHeader = ""

        for line in lines.dropFirst() where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append((name, value))
            let lower = name.lowercased()
            if lower == "transfer-encoding" {
                transferEncodingPresent = true
            } else if lower == "content-length" {
                contentLengths.append(value)
            } else if lower == "connection" {
                connectionHeader = value.lowercased()
            }
        }

        if transferEncodingPresent || contentLengths.count > 1 {
            return .error(400, Data(#"{"error":"invalid_framing"}"#.utf8))
        }

        let contentLength: Int
        if let rawLen = contentLengths.first {
            guard let parsed = Int(rawLen), parsed >= 0 else {
                return .error(400, Data(#"{"error":"invalid_content_length"}"#.utf8))
            }
            contentLength = parsed
        } else {
            contentLength = 0
        }

        if contentLength > maxBodyBytes {
            return .error(413, Data(#"{"error":"body_too_large"}"#.utf8))
        }

        while buffer.count < contentLength {
            let n = Darwin.recv(fd, &temp, temp.count, 0)
            if n <= 0 {
                return .eof
            }
            buffer.append(temp, count: n)
        }

        let body = contentLength > 0 ? buffer.subdata(in: 0..<contentLength) : Data()
        if contentLength > 0 {
            buffer.removeSubrange(0..<contentLength)
        }

        let wantsClose = connectionHeader.contains("close") || (httpVersion == "HTTP/1.0" && !connectionHeader.contains("keep-alive"))
        return .request(ParsedRequest(
            method: method,
            path: path,
            headers: headers,
            body: body,
            wantsClose: wantsClose,
            peerAddress: peerAddress
        ))
    }

    private struct RoutedResponse: Sendable {
        let status: Int
        let headers: [(String, String)]
        let body: Data
    }

    private final class DisconnectFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var markedCode: String?
        private var markedMessage: String?

        func mark(code: String, message: String) {
            lock.withLock {
                if markedCode == nil {
                    markedCode = code
                    markedMessage = message
                }
            }
        }

        func take() -> (code: String, message: String)? {
            lock.withLock {
                guard let code = markedCode, let message = markedMessage else { return nil }
                return (code, message)
            }
        }
    }

    private func routeRequest(_ req: ParsedRequest, authClient: AuthenticatedHTTPClient) async -> RoutedResponse {
        let sessionHeader = req.headers.first { $0.name.lowercased() == "mcp-session-id" }?.value

        if req.method == "DELETE" {
            if let sid = sessionHeader {
                if let ownerKey = await store.sessionClientKey(for: sid), ownerKey != authClient.clientKey {
                    return Self.forbiddenResponse(
                        code: "session_owner_mismatch",
                        message: "このセッションの所有者トークンと一致しないため操作を拒否しました。"
                    )
                }
                _ = await store.removeSession(sid)
            }
            return RoutedResponse(
                status: 204,
                headers: [("Cache-Control", "no-store")],
                body: Data()
            )
        }

        let message: JSONValue
        do {
            message = try JSONValue.parse(data: req.body)
        } catch {
            return RoutedResponse(
                status: 400,
                headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                body: Data(#"{"error":"invalid_json"}"#.utf8)
            )
        }

        let method = message["method"]?.stringValue
        let userAgent = req.headers.first { $0.name.lowercased() == "user-agent" }?.value
        let remoteAddr = Self.extractRemoteAddress(from: req.headers, peerAddress: req.peerAddress)
        let infoName = message["params"]?["clientInfo"]?["name"]?.stringValue
        let resolvedDisplayName: String
        if !AccessControlService.isGenericClientName(infoName),
           let cleanInfo = ClientActivityRegistry.sanitize(infoName)
        {
            resolvedDisplayName = cleanInfo
        } else {
            resolvedDisplayName = authClient.isSharedToken
                ? SessionStore.inferClientName(fromUserAgent: userAgent)
                : authClient.defaultDisplayName
        }

        let activeSessionID: String
        let activeClientKey = authClient.clientKey
        let activeDisplayName: String
        let mux: BridgeMultiplexer
        var ephemeralOneShot = false

        if method == "initialize" {
            if case .denied(let code, let msg) = accessControl.evaluateConnection(
                clientKey: activeClientKey,
                transport: "http",
                displayName: resolvedDisplayName,
                remoteAddress: remoteAddr
            ) {
                return Self.forbiddenResponse(code: code, message: msg)
            }
            switch await store.createSession(
                clientKey: activeClientKey,
                tokenID: authClient.tokenID,
                displayName: resolvedDisplayName,
                userAgent: userAgent,
                remoteAddress: remoteAddr
            ) {
            case .created(let id, let m):
                activeSessionID = id
                activeDisplayName = resolvedDisplayName
                mux = m
            case .capacityExhausted:
                return RoutedResponse(
                    status: 503,
                    headers: [
                        ("Content-Type", "application/json"),
                        ("Retry-After", "2"),
                        ("Cache-Control", "no-store"),
                    ],
                    body: Data(#"{"error":"too_many_active_sessions"}"#.utf8)
                )
            }
        } else if let sid = sessionHeader, !sid.isEmpty {
            guard let started = await store.beginRequest(for: sid) else {
                return RoutedResponse(
                    status: 404,
                    headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
                    body: Data(#"{"error":"session_not_found"}"#.utf8)
                )
            }
            guard started.clientKey == authClient.clientKey else {
                await store.endRequest(for: sid)
                recordBlockedToolCallIfNeeded(
                    message: message,
                    sessionID: "http-\(sid)",
                    clientKey: activeClientKey,
                    clientName: resolvedDisplayName,
                    code: "session_owner_mismatch"
                )
                return Self.forbiddenResponse(
                    code: "session_owner_mismatch",
                    message: "このセッションの所有者トークンと一致しないためアクセスを拒否しました。"
                )
            }
            if accessControl.isSessionDisconnected("http-\(sid)") {
                await store.endRequest(for: sid)
                _ = await store.removeSession(sid)
                recordBlockedToolCallIfNeeded(
                    message: message,
                    sessionID: "http-\(sid)",
                    clientKey: started.clientKey,
                    clientName: started.displayName,
                    code: "session_disconnected"
                )
                return Self.forbiddenResponse(
                    code: "session_disconnected",
                    message: "このセッションは管理者により切断されました。再接続してください。"
                )
            }
            if case .denied(let code, let msg) = accessControl.evaluateConnection(
                clientKey: started.clientKey,
                transport: "http",
                displayName: started.displayName,
                remoteAddress: started.remoteAddress
            ) {
                await store.endRequest(for: sid)
                _ = await store.removeSession(sid)
                recordBlockedToolCallIfNeeded(
                    message: message,
                    sessionID: "http-\(sid)",
                    clientKey: started.clientKey,
                    clientName: started.displayName,
                    code: code
                )
                return Self.forbiddenResponse(code: code, message: msg)
            }
            activeSessionID = sid
            activeDisplayName = started.displayName
            mux = started.multiplexer
        } else {
            if case .denied(let code, let msg) = accessControl.evaluateConnection(
                clientKey: activeClientKey,
                transport: "http",
                displayName: resolvedDisplayName,
                remoteAddress: remoteAddr
            ) {
                recordBlockedToolCallIfNeeded(
                    message: message,
                    sessionID: "-",
                    clientKey: activeClientKey,
                    clientName: resolvedDisplayName,
                    code: code
                )
                return Self.forbiddenResponse(code: code, message: msg)
            }
            switch await store.createSession(
                clientKey: activeClientKey,
                tokenID: authClient.tokenID,
                displayName: resolvedDisplayName,
                userAgent: userAgent,
                remoteAddress: remoteAddr
            ) {
            case .created(let id, let m):
                activeSessionID = id
                activeDisplayName = resolvedDisplayName
                mux = m
                ephemeralOneShot = true
            case .capacityExhausted:
                return RoutedResponse(
                    status: 503,
                    headers: [
                        ("Content-Type", "application/json"),
                        ("Retry-After", "2"),
                        ("Cache-Control", "no-store"),
                    ],
                    body: Data(#"{"error":"too_many_active_sessions"}"#.utf8)
                )
            }
        }

        // リクエスト実行中でも管理者の切断・ブロック・トークン失効・緊急停止を 200ms 間隔で検知し、上流ごと即座に解除する
        let disconnectFlag = DisconnectFlag()
        let isToolExecution = (method == "tools/call" || method == "cua/driver/v1/exchange")
        let watchTask = Task { [store, accessControl, activeSessionID, activeClientKey, activeDisplayName, remoteAddr, authClient, mux, isToolExecution] in
            while !Task.isCancelled {
                if let hit = Self.evaluateActiveDisconnect(
                    accessControl: accessControl,
                    sessionID: activeSessionID,
                    tokenID: authClient.tokenID,
                    clientKey: activeClientKey,
                    displayName: activeDisplayName,
                    remoteAddress: remoteAddr
                ) {
                    disconnectFlag.mark(code: hit.code, message: hit.message)
                    _ = await store.removeSession(activeSessionID)
                    mux.cancelInFlight()
                    await mux.close()
                    break
                }
                if isToolExecution {
                    mux.abortInFlightIfPolicyChanged()
                }
                try? await Task.sleep(for: .milliseconds(200))
            }
        }

        let reply = await mux.handleMessage(message)
        watchTask.cancel()

        // Multiplexer 側 100ms 監視が watchTask より先に処理を打ち切って戻った場合でも、
        // 応答前に切断・失効・ブロック状態を再確認し確実にセッション回収と 403 応答を行う。
        let finalDisconnect = disconnectFlag.take() ?? Self.evaluateActiveDisconnect(
            accessControl: accessControl,
            sessionID: activeSessionID,
            tokenID: authClient.tokenID,
            clientKey: activeClientKey,
            displayName: activeDisplayName,
            remoteAddress: remoteAddr
        )
        if let disconnected = finalDisconnect {
            if !ephemeralOneShot {
                await store.endRequest(for: activeSessionID)
            }
            _ = await store.removeSession(activeSessionID)
            mux.cancelInFlight()
            await mux.close()
            return Self.forbiddenResponse(code: disconnected.code, message: disconnected.message)
        }

        if ephemeralOneShot {
            _ = await store.removeSession(activeSessionID)
        } else {
            await store.endRequest(for: activeSessionID)
        }

        // JSON-RPC Notification（notifications/initialized 等）は 202 Accepted を返す
        guard let reply else {
            return RoutedResponse(
                status: 202,
                headers: [
                    ("Mcp-Session-Id", activeSessionID),
                    ("Cache-Control", "no-store"),
                ],
                body: Data()
            )
        }

        let bodyData = (try? reply.serializedData()) ?? Data("{}".utf8)
        return RoutedResponse(
            status: 200,
            headers: [
                ("Content-Type", "application/json"),
                ("Mcp-Session-Id", activeSessionID),
                ("Cache-Control", "no-store"),
            ],
            body: bodyData
        )
    }

    private func writeHTTPResponse(
        fd: Int32,
        status: Int,
        reason: String,
        headers: [(String, String)],
        body: Data
    ) -> Bool {
        var head = "HTTP/1.1 \(status) \(reason)\r\n"
        for (k, v) in headers {
            head += "\(k): \(v)\r\n"
        }
        if status != 204 {
            head += "Content-Length: \(body.count)\r\n"
        }
        head += "\r\n"

        var packet = Data(head.utf8)
        packet.append(body)

        return packet.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var sent = 0
            while sent < packet.count {
                let n = Darwin.send(fd, base.advanced(by: sent), packet.count - sent, 0)
                if n <= 0 {
                    if errno == EINTR { continue }
                    return false
                }
                sent += n
            }
            return true
        }
    }

    private func reasonPhrase(_ status: Int) -> String {
        switch status {
        case 200: return "OK"
        case 202: return "Accepted"
        case 204: return "No Content"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 405: return "Method Not Allowed"
        case 413: return "Payload Too Large"
        case 431: return "Request Header Fields Too Large"
        case 503: return "Service Unavailable"
        default: return "Error"
        }
    }

    private func recordBlockedToolCallIfNeeded(
        message: JSONValue,
        sessionID: String,
        clientKey: String,
        clientName: String,
        code: String
    ) {
        guard let method = message["method"]?.stringValue,
              method == "tools/call" || method == "cua/driver/v1/exchange" else {
            return
        }
        var toolName = method
        if method == "tools/call" {
            toolName = message["params"]?["name"]?.stringValue ?? "tools/call"
        } else if method == "cua/driver/v1/exchange" {
            let params = message["params"]
            let env = params?["envelope"]?.objectValue != nil ? params?["envelope"] : params
            toolName = env?["tool"]?.stringValue
                ?? env?["name"]?.stringValue
                ?? env?["tool_name"]?.stringValue
                ?? method
        }
        auditLog.append(AuditLogEntry(
            sessionID: sessionID,
            transport: "http",
            clientKey: clientKey,
            clientName: clientName,
            toolName: toolName,
            durationMs: 0,
            outcome: "blocked",
            detail: code
        ))
    }

    private static func evaluateActiveDisconnect(
        accessControl: AccessControlService,
        sessionID: String,
        tokenID: String?,
        clientKey: String,
        displayName: String,
        remoteAddress: String?
    ) -> (code: String, message: String)? {
        if accessControl.isSessionDisconnected("http-\(sessionID)") {
            return (
                "session_disconnected",
                "このセッションは実行中に管理者により切断されました。再接続してください。"
            )
        }
        if let tokenID, !accessControl.isTokenActive(tokenID) {
            return (
                "token_revoked",
                "使用中のクライアントトークンは失効しました。新しいトークンで再接続してください。"
            )
        }
        if case .denied(let code, let msg) = accessControl.evaluateConnection(
            clientKey: clientKey,
            transport: "http",
            displayName: displayName,
            remoteAddress: remoteAddress
        ) {
            return (code, msg)
        }
        return nil
    }

    private static func forbiddenResponse(code: String, message: String) -> RoutedResponse {
        let payload: JSONValue = .object([
            "error": .string(code),
            "message": .string(message),
        ])
        let data = (try? payload.serializedData()) ?? Data(#"{"error":"forbidden"}"#.utf8)
        return RoutedResponse(
            status: 403,
            headers: [("Content-Type", "application/json"), ("Cache-Control", "no-store")],
            body: data
        )
    }

    static func formatSocketAddress(_ storage: inout sockaddr_storage) -> String? {
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if storage.ss_family == sa_family_t(AF_INET) {
            return withUnsafePointer(to: &storage) { rawPtr in
                rawPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    var addr = sinPtr.pointee.sin_addr
                    guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    return String(decoding: bytes, as: UTF8.self)
                }
            }
        }
        if storage.ss_family == sa_family_t(AF_INET6) {
            return withUnsafePointer(to: &storage) { rawPtr in
                rawPtr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
                    var addr = sin6Ptr.pointee.sin6_addr
                    guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    return String(decoding: bytes, as: UTF8.self)
                }
            }
        }
        return nil
    }

    static func extractRemoteAddress(
        from headers: [(name: String, value: String)],
        peerAddress: String?
    ) -> String {
        let isLoopbackPeer = (peerAddress == nil || peerAddress == "127.0.0.1" || peerAddress == "::1")
        if isLoopbackPeer {
            if let cfIP = headers.first(where: { $0.name.lowercased() == "cf-connecting-ip" })?.value,
               let clean = ClientActivityRegistry.sanitize(cfIP, maxLength: 64) {
                return clean
            }
            if let xff = headers.first(where: { $0.name.lowercased() == "x-forwarded-for" })?.value,
               let firstIP = xff.split(separator: ",").first,
               let clean = ClientActivityRegistry.sanitize(String(firstIP), maxLength: 64) {
                return clean
            }
        }
        if let peerAddress, let cleanPeer = ClientActivityRegistry.sanitize(peerAddress, maxLength: 64) {
            return cleanPeer
        }
        return "127.0.0.1"
    }
}
