import CryptoKit
import Darwin
import Foundation

public enum UpstreamError: Error, CustomStringConvertible, Sendable {
    case processNotRunning
    case invalidResponse(String)
    case rpcError(code: Int, message: String)
    case paused
    case pausedUnconfirmed(String)
    case readOnlyAborted(stopConfirmed: Bool, detail: String)
    case closed

    public var description: String {
        switch self {
        case .processNotRunning:
            return "上流の cua-driver プロセスが起動していません"
        case .invalidResponse(let detail):
            return "上流からの不正な応答: \(detail)"
        case .rpcError(let code, let message):
            return "上流 RPC エラー (\(code)): \(message)"
        case .paused:
            return "緊急一時停止により上流操作を中断しました"
        case .pausedUnconfirmed(let detail):
            return "緊急停止を指示しましたが外部 CuaDriver デーモンの停止を確認できませんでした: \(detail)"
        case .readOnlyAborted(let stopConfirmed, let detail):
            if stopConfirmed {
                return "読み取り専用モードへの切替により上流操作を中断しました"
            }
            return "読み取り専用モードへの切替に伴い上流プロセスの停止を確認できませんでした: \(detail)"
        case .closed:
            return "上流の接続が閉じられました"
        }
    }
}

public extension UpstreamError {
    /// ローカル拡張ツール内で上流の緊急停止系・読取専用中断系エラーを共通の中断レスポンスへ変換する
    func toAbort(using isAborted: (@Sendable () -> BridgeExecutionAbort?)?) -> BridgeExecutionAbort? {
        switch self {
        case .paused:
            return isAborted?() ?? .paused
        case .pausedUnconfirmed(let detail):
            return .pausedUnconfirmed(detail: detail)
        case .readOnlyAborted(let stopConfirmed, let detail):
            if stopConfirmed {
                return isAborted?() ?? BridgeExecutionAbort(
                    code: "bridge_read_only_mode",
                    message: "CuaSkyBridge が読み取り専用モードへ切り替えられたため実行中の操作を中断しました。",
                    extraFields: ["stop_confirmed": .bool(true)]
                )
            }
            return BridgeExecutionAbort(
                code: "bridge_read_only_unconfirmed",
                message: "読み取り専用モードへの切替に伴い停止確認に失敗しました: \(detail)",
                extraFields: [
                    "stop_confirmed": .bool(false),
                    "detail": .string(detail),
                ]
            )
        default:
            return nil
        }
    }
}

public typealias DaemonPauseHandler = @Sendable (_ executablePath: String, _ socketPath: String?) -> (confirmed: Bool, detail: String)
public typealias DirectChildStopHandler = @Sendable (_ process: Process?) -> (confirmed: Bool, detail: String)
public typealias ToolDispatchGuard = @Sendable (_ toolName: String, _ arguments: JSONValue) -> UpstreamError?

private struct UncheckedSendableBox<T>: @unchecked Sendable {
    let value: T
}

/// 上流の `cua-driver mcp` 子プロセスとの stdio JSON-RPC 通信を管理・多重化する Actor
/// パイプからのブロッキング読み取りは専用 DispatchQueue 上で行い、協調スレッドプールを占有しない。
public actor UpstreamProcessSession: UpstreamCaller {
    /// 子プロセス終了・中断理由を世代ごとにロック下で即座に確定し、EOF/書き込みエラーとの競合を根絶する
    private enum TerminationReason: Equatable, Sendable {
        case active
        case paused
        case pausedPendingDaemonStop
        case pausedUnconfirmed(String)
        case readOnlyPendingStop
        case readOnlyAborted
        case readOnlyUnconfirmed(String)
        case closed
    }

    /// 共有外部デーモン (`CuaDriver.app`) の停止処理を同一プロセス内・他ブリッジプロセス間の双方で直列化する
    public final class SharedDaemonPauseCoordinator: @unchecked Sendable {
        public static let shared = SharedDaemonPauseCoordinator()

        private struct ActiveCycle {
            var completions: [@Sendable ((confirmed: Bool, detail: String)) -> Void]
            var waiters: [CheckedContinuation<Void, Never>]
        }

        private let lock = NSLock()
        private var inFlight: [String: ActiveCycle] = [:]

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

        /// デーモンキーに対応するクロスプロセス `flock` 用ロックファイルパスを返す
        public static func lockFileURL(forKey key: String) -> URL {
            let dir = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".cache/cua-sky-bridge/daemon-locks", isDirectory: true)
            let digest = SHA256.hash(data: Data(key.utf8))
            let hex = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
            return dir.appendingPathComponent("\(hex).lock")
        }

        private static func openLockFD(forKey key: String) -> (fd: Int32, alreadyLocked: Bool)? {
            let url = lockFileURL(forKey: key)
            let dir = url.deletingLastPathComponent()
            try? FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            _ = Darwin.chmod(dir.path, 0o700)
            let fd = Darwin.open(url.path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
            guard fd >= 0 else { return nil }
            _ = Darwin.fchmod(fd, 0o600)
            if bsdFlock(fd, LOCK_EX | LOCK_NB) == 0 {
                return (fd, true)
            }
            if errno == EWOULDBLOCK {
                return (fd, false)
            }
            Darwin.close(fd)
            return nil
        }

        /// 注意: 同一プロセス内では `inFlight[key] == nil` を確認した後でのみ呼ぶこと（macOS の `flock` は FD 単位のため）
        private static func probeExternalLockHeld(forKey key: String) -> Bool {
            let url = lockFileURL(forKey: key)
            guard FileManager.default.fileExists(atPath: url.path) else {
                return false
            }
            let fd = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
            guard fd >= 0 else { return false }
            defer { Darwin.close(fd) }
            if bsdFlock(fd, LOCK_SH | LOCK_NB) == 0 {
                _ = bsdFlock(fd, LOCK_UN)
                return false
            }
            return errno == EWOULDBLOCK
        }

        private static func waitForExternalLockRelease(forKey key: String) async {
            let url = lockFileURL(forKey: key)
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { continuation.resume() }
                    let fd = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
                    guard fd >= 0 else { return }
                    defer { Darwin.close(fd) }
                    while bsdFlock(fd, LOCK_SH) != 0 {
                        if errno == EINTR { continue }
                        return
                    }
                    _ = bsdFlock(fd, LOCK_UN)
                }
            }
        }

        func beginOrJoinStop(
            forKey key: String,
            run: @escaping @Sendable () -> (confirmed: Bool, detail: String),
            onComplete: @escaping @Sendable ((confirmed: Bool, detail: String)) -> Void
        ) {
            let (shouldStart, lockInfo): (Bool, (fd: Int32, alreadyLocked: Bool)?) = lock.withLock {
                if var existing = inFlight[key] {
                    existing.completions.append(onComplete)
                    inFlight[key] = existing
                    return (false, nil)
                }
                inFlight[key] = ActiveCycle(completions: [onComplete], waiters: [])
                return (true, Self.openLockFD(forKey: key))
            }
            guard shouldStart else { return }

            Task.detached(priority: .userInitiated) {
                var activeFD = lockInfo?.fd
                defer {
                    if let fd = activeFD {
                        _ = Self.bsdFlock(fd, LOCK_UN)
                        Darwin.close(fd)
                        activeFD = nil
                    }
                }
                if let fd = activeFD, lockInfo?.alreadyLocked == false {
                    while Self.bsdFlock(fd, LOCK_EX) != 0 {
                        if errno == EINTR { continue }
                        break
                    }
                }
                let outcome = run()
                // 先に外部プロセス用 flock を解放してからプロセス内の inFlight と待機継続を解除する
                if let fd = activeFD {
                    _ = Self.bsdFlock(fd, LOCK_UN)
                    Darwin.close(fd)
                    activeFD = nil
                }
                let cycle: ActiveCycle? = self.lock.withLock {
                    self.inFlight.removeValue(forKey: key)
                }
                guard let cycle else { return }
                // 参加済みセッションの状態確定を先に終えてから待機継続を再開する
                for completion in cycle.completions {
                    completion(outcome)
                }
                for waiter in cycle.waiters {
                    waiter.resume()
                }
            }
        }

        func isStopping(forKey key: String) -> Bool {
            let hasLocal = lock.withLock { inFlight[key] != nil }
            if hasLocal { return true }
            return Self.probeExternalLockHeld(forKey: key)
        }

        private func waitInProcessIfStopping(forKey key: String) async {
            let alreadyClear = lock.withLock { inFlight[key] == nil }
            if alreadyClear { return }
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resumeImmediately: Bool = lock.withLock {
                    guard var cycle = inFlight[key] else {
                        return true
                    }
                    cycle.waiters.append(continuation)
                    inFlight[key] = cycle
                    return false
                }
                if resumeImmediately {
                    continuation.resume()
                }
            }
        }

        func waitIfStopping(forKey key: String) async {
            while true {
                let hasLocal = lock.withLock { inFlight[key] != nil }
                if hasLocal {
                    await waitInProcessIfStopping(forKey: key)
                    continue
                }
                if Self.probeExternalLockHeld(forKey: key) {
                    await Self.waitForExternalLockRelease(forKey: key)
                    continue
                }
                break
            }
        }
    }

    private final class ReaderStopHandle: @unchecked Sendable {
        private let lock = NSLock()
        private let readFD: Int32
        private var writeFD: Int32
        private var stopped = false

        init?() {
            var fds: [Int32] = [-1, -1]
            guard Darwin.pipe(&fds) == 0 else { return nil }
            _ = Darwin.fcntl(fds[0], F_SETFD, FD_CLOEXEC)
            _ = Darwin.fcntl(fds[1], F_SETFD, FD_CLOEXEC)
            self.readFD = fds[0]
            self.writeFD = fds[1]
        }

        var pollFD: Int32 { readFD }

        var isStopped: Bool {
            lock.withLock { stopped }
        }

        func signalStop() {
            lock.withLock {
                stopped = true
                if writeFD >= 0 {
                    var byte: UInt8 = 1
                    _ = Darwin.write(writeFD, &byte, 1)
                    Darwin.close(writeFD)
                    writeFD = -1
                }
            }
        }

        func closeFDs() {
            lock.withLock {
                stopped = true
                if writeFD >= 0 {
                    Darwin.close(writeFD)
                    writeFD = -1
                }
            }
            if readFD >= 0 {
                Darwin.close(readFD)
            }
        }
    }

    private final class RuntimeControl: @unchecked Sendable {
        private let lock = NSLock()
        private var process: Process?
        private var stdinHandle: FileHandle?
        private var readerStop: ReaderStopHandle?
        private var closed = false
        private var generation: UInt64 = 0
        private var reasonByGeneration: [UInt64: TerminationReason] = [:]
        private var inFlightToolRequestsByGen: [UInt64: Int] = [:]
        private var daemonStopDispatchedForGen: Set<UInt64> = []
        private var pendingStopGenerations: Set<UInt64> = []
        private var stopConfirmWaiters: [CheckedContinuation<Void, Never>] = []
        private var disconnectConfirmPending = false
        private var disconnectStopTask: Task<Void, Never>?

        func isClosed() -> Bool {
            lock.withLock { closed }
        }

        func currentGeneration() -> UInt64 {
            lock.withLock { generation }
        }

        func setActive(process: Process, stdinHandle: FileHandle, readerStop: ReaderStopHandle?) -> UInt64 {
            lock.withLock {
                self.process = process
                self.stdinHandle = stdinHandle
                self.readerStop = readerStop
                self.generation &+= 1
                let gen = self.generation
                self.reasonByGeneration[gen] = .active
                if reasonByGeneration.count > 16 {
                    let minKeep = gen >= 16 ? gen - 16 : 0
                    reasonByGeneration = reasonByGeneration.filter { $0.key >= minKeep }
                    inFlightToolRequestsByGen = inFlightToolRequestsByGen.filter { $0.key >= minKeep }
                    daemonStopDispatchedForGen = daemonStopDispatchedForGen.filter { $0 >= minKeep }
                }
                return gen
            }
        }

        func currentStdinHandle() -> (handle: FileHandle, generation: UInt64)? {
            lock.withLock {
                guard !closed, let handle = stdinHandle else { return nil }
                return (handle, generation)
            }
        }

        func reason(forGeneration gen: UInt64) -> TerminationReason {
            lock.withLock {
                if closed { return .closed }
                return reasonByGeneration[gen] ?? .active
            }
        }

        /// 世代がアクティブな間だけツール実行中カウントを増やす（増やせない場合は停止理由または nil を返す）
        func tryBeginInFlightToolRequest(forGeneration gen: UInt64) -> TerminationReason? {
            lock.withLock {
                if closed { return .closed }
                let reason = reasonByGeneration[gen] ?? .active
                guard reason == .active else { return reason }
                guard generation == gen, stdinHandle != nil else { return nil }
                inFlightToolRequestsByGen[gen, default: 0] += 1
                return .active
            }
        }

        func decrementInFlightToolRequest(forGeneration gen: UInt64) {
            lock.withLock {
                guard let count = inFlightToolRequestsByGen[gen] else { return }
                if count <= 1 {
                    inFlightToolRequestsByGen.removeValue(forKey: gen)
                } else {
                    inFlightToolRequestsByGen[gen] = count - 1
                }
            }
        }

        @discardableResult
        func terminateAndCloseStdin(
            reason: TerminationReason,
            isExternalDaemonProxy _: Bool = false
        ) -> (hadActive: Bool, generation: UInt64, shouldConfirmStop: Bool, terminatedProcess: Process?) {
            let captured: (Process?, FileHandle?, ReaderStopHandle?, UInt64, Bool, [CheckedContinuation<Void, Never>]) = lock.withLock {
                let activeGen = generation
                var waitersToResume: [CheckedContinuation<Void, Never>] = []
                if reason == .closed {
                    closed = true
                }
                var shouldConfirmStop = false
                let current = reasonByGeneration[activeGen] ?? .active
                if reason == .closed {
                    reasonByGeneration[activeGen] = .closed
                    if process != nil {
                        disconnectConfirmPending = true
                    }
                    pendingStopGenerations.removeAll()
                    waitersToResume = stopConfirmWaiters
                    stopConfirmWaiters.removeAll()
                } else if reason == .paused {
                    let hasInFlightTools = (inFlightToolRequestsByGen[activeGen] ?? 0) > 0
                    if hasInFlightTools {
                        if current == .active {
                            reasonByGeneration[activeGen] = .pausedPendingDaemonStop
                        }
                        if (current == .active || current == .pausedPendingDaemonStop),
                           !daemonStopDispatchedForGen.contains(activeGen)
                        {
                            daemonStopDispatchedForGen.insert(activeGen)
                            pendingStopGenerations.insert(activeGen)
                            shouldConfirmStop = true
                        }
                    } else if current == .active {
                        reasonByGeneration[activeGen] = .paused
                    }
                } else if reason == .readOnlyAborted {
                    let hasInFlightTools = (inFlightToolRequestsByGen[activeGen] ?? 0) > 0
                    if hasInFlightTools {
                        if current == .active {
                            reasonByGeneration[activeGen] = .readOnlyPendingStop
                        }
                        if (current == .active || current == .readOnlyPendingStop),
                           !daemonStopDispatchedForGen.contains(activeGen)
                        {
                            daemonStopDispatchedForGen.insert(activeGen)
                            pendingStopGenerations.insert(activeGen)
                            shouldConfirmStop = true
                        }
                    } else if current == .active {
                        reasonByGeneration[activeGen] = .readOnlyAborted
                    }
                } else if process != nil || stdinHandle != nil, current == .active {
                    reasonByGeneration[activeGen] = reason
                }

                let p = process
                let h = stdinHandle
                let rStop = readerStop
                process = nil
                stdinHandle = nil
                readerStop = nil
                return (p, h, rStop, activeGen, shouldConfirmStop, waitersToResume)
            }
            captured.2?.signalStop()
            try? captured.1?.close()
            if let proc = captured.0, proc.isRunning {
                proc.terminate()
            }
            for waiter in captured.5 {
                waiter.resume()
            }
            return (captured.0 != nil || captured.1 != nil, captured.3, captured.4, captured.0)
        }

        func clearActiveIfGeneration(_ gen: UInt64) {
            let rStop: ReaderStopHandle? = lock.withLock {
                guard generation == gen else { return nil }
                let stop = readerStop
                process = nil
                stdinHandle = nil
                readerStop = nil
                return stop
            }
            rStop?.signalStop()
        }

        func hasPendingStopConfirmation() -> Bool {
            lock.withLock { !closed && !pendingStopGenerations.isEmpty }
        }

        func isDisconnectStopPending() -> Bool {
            lock.withLock { disconnectConfirmPending }
        }

        func ensureDisconnectStopTask(
            fallbackProcess: Process?,
            stopHandler: @escaping DirectChildStopHandler
        ) -> Task<Void, Never>? {
            lock.withLock {
                if let existing = disconnectStopTask {
                    return existing
                }
                guard let proc = fallbackProcess else {
                    disconnectConfirmPending = false
                    return nil
                }
                disconnectConfirmPending = true
                let procBox = UncheckedSendableBox(value: proc)
                let task = Task.detached(priority: .userInitiated) { [weak self] in
                    _ = stopHandler(procBox.value)
                    self?.lock.withLock {
                        self?.disconnectConfirmPending = false
                    }
                }
                disconnectStopTask = task
                return task
            }
        }

        func waitForPendingStopConfirmations() async {
            let alreadyClear = lock.withLock { closed || pendingStopGenerations.isEmpty }
            if alreadyClear { return }
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let shouldResumeNow: Bool = lock.withLock {
                    if closed || pendingStopGenerations.isEmpty {
                        return true
                    }
                    stopConfirmWaiters.append(continuation)
                    return false
                }
                if shouldResumeNow {
                    continuation.resume()
                }
            }
        }

        func resolveDaemonPause(forGeneration gen: UInt64, confirmed: Bool, detail: String) {
            let waiters: [CheckedContinuation<Void, Never>] = lock.withLock {
                pendingStopGenerations.remove(gen)
                if !closed {
                    switch reasonByGeneration[gen] ?? .active {
                    case .pausedPendingDaemonStop:
                        reasonByGeneration[gen] = confirmed ? .paused : .pausedUnconfirmed(detail)
                    case .readOnlyPendingStop:
                        reasonByGeneration[gen] = confirmed ? .readOnlyAborted : .readOnlyUnconfirmed(detail)
                    default:
                        break
                    }
                }
                guard closed || pendingStopGenerations.isEmpty else { return [] }
                let drained = stopConfirmWaiters
                stopConfirmWaiters.removeAll()
                return drained
            }
            for waiter in waiters {
                waiter.resume()
            }
        }
    }

    private let executablePath: String
    private let arguments: [String]
    private let isExternalDaemonProxy: Bool
    private let proxySocketPath: String?
    private let sharedDaemonKey: String?
    private let daemonPauseHandler: DaemonPauseHandler
    private let directChildStopHandler: DirectChildStopHandler
    private var isPausedChecker: (@Sendable () -> Bool)?
    private var toolDispatchGuard: ToolDispatchGuard?
    private let runtime = RuntimeControl()
    private var process: Process?
    private var stdinHandle: FileHandle?
    private var activeGeneration: UInt64 = 0
    private var readTask: Task<Void, Never>?
    private final class AsyncWriteGate: @unchecked Sendable {
        private let lock = NSLock()
        private var isBusy = false
        private var waiters: [CheckedContinuation<Void, Never>] = []

        func acquire() async {
            await withCheckedContinuation { continuation in
                lock.lock()
                if !isBusy {
                    isBusy = true
                    lock.unlock()
                    continuation.resume()
                } else {
                    waiters.append(continuation)
                    lock.unlock()
                }
            }
        }

        func release() {
            lock.lock()
            if !waiters.isEmpty {
                let next = waiters.removeFirst()
                lock.unlock()
                next.resume()
            } else {
                isBusy = false
                lock.unlock()
            }
        }
    }

    private let writerQueue = DispatchQueue(
        label: "io.github.kamihicouki.cua-sky-bridge.upstream-writer",
        qos: .userInitiated
    )
    private let writeGate = AsyncWriteGate()

    private struct PendingRequestEntry {
        let generation: UInt64
        let isToolCall: Bool
        let continuation: CheckedContinuation<JSONValue, Error>
    }

    private var internalCounter: UInt64 = 0
    private var pendingRequests: [String: PendingRequestEntry] = [:]
    private var isClosed = false
    private var needsReinitialize = false
    private var reinitializeTask: Task<Void, Error>?
    private var reinitializeToken: UUID?
    private var lastInitializeMessage: JSONValue?
    private var lastInitializedNotification: JSONValue?

    private static let internalPrefix = "__sky_internal_"
    private static let ignoreSigPipeOnce: Void = {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
    }()

    private static func extractSocketArgument(from arguments: [String]) -> String? {
        var i = 0
        while i < arguments.count {
            let arg = arguments[i]
            if arg == "--socket", i + 1 < arguments.count {
                let candidate = arguments[i + 1]
                if !candidate.isEmpty {
                    return candidate
                }
                break
            } else if arg.hasPrefix("--socket=") {
                let candidate = String(arg.dropFirst("--socket=".count))
                if !candidate.isEmpty {
                    return candidate
                }
                break
            }
            i += 1
        }
        return nil
    }

    /// `cua-driver mcp` が外部デーモン（CuaDriver.app）へのプロキシ構成かどうかと `--socket` 指定を判定する
    public static func detectExternalDaemonProxy(
        executablePath: String,
        arguments: [String]
    ) -> (isProxy: Bool, socketPath: String?) {
        let rawURL = URL(fileURLWithPath: executablePath)
        let resolvedURL = rawURL.resolvingSymlinksInPath()
        let exeName = rawURL.lastPathComponent
        let resolvedName = resolvedURL.lastPathComponent
        guard (exeName == "cua-driver" || resolvedName == "cua-driver"),
              arguments.first == "mcp",
              !arguments.contains("--direct")
        else {
            return (false, nil)
        }

        return (true, extractSocketArgument(from: arguments))
    }

    public init(
        executablePath: String,
        arguments: [String] = ["mcp"],
        isPausedChecker: (@Sendable () -> Bool)? = nil,
        isExternalDaemonProxyOverride: Bool? = nil,
        daemonPauseHandler: DaemonPauseHandler? = nil,
        directChildStopHandler: DirectChildStopHandler? = nil,
        daemonKeyOverride: String? = nil
    ) {
        self.executablePath = executablePath
        self.arguments = arguments
        self.isPausedChecker = isPausedChecker
        let detected = Self.detectExternalDaemonProxy(executablePath: executablePath, arguments: arguments)
        let isProxy = isExternalDaemonProxyOverride ?? detected.isProxy
        self.isExternalDaemonProxy = isProxy
        let explicitSock = detected.socketPath ?? Self.extractSocketArgument(from: arguments)
        self.proxySocketPath = detected.socketPath ?? explicitSock
        if let daemonKeyOverride, !daemonKeyOverride.isEmpty {
            self.sharedDaemonKey = isProxy ? daemonKeyOverride : nil
        } else if isProxy {
            if let explicitSock {
                self.sharedDaemonKey = "socket:\(URL(fileURLWithPath: explicitSock).standardizedFileURL.path)"
            } else if detected.isProxy {
                self.sharedDaemonKey = "default-cua-driver-daemon"
            } else {
                let resolvedExe = URL(fileURLWithPath: executablePath).resolvingSymlinksInPath().path
                self.sharedDaemonKey = "mock:\(resolvedExe)\0\(arguments.first ?? "")"
            }
        } else {
            self.sharedDaemonKey = nil
        }
        self.daemonPauseHandler = daemonPauseHandler ?? Self.defaultDaemonPauseHandler
        self.directChildStopHandler = directChildStopHandler ?? Self.confirmDirectChildTermination
    }

    /// 緊急一時停止中かどうかを判定するクロージャを設定する
    public func setPauseChecker(_ checker: (@Sendable () -> Bool)?) {
        self.isPausedChecker = checker
    }

    /// ツール送信直前に Pause / Read-Only / 切断を再検証するガードクロージャを設定する
    public func setToolDispatchGuard(_ guardFn: ToolDispatchGuard?) {
        self.toolDispatchGuard = guardFn
    }

    private static func extractDispatchedTool(from message: JSONValue) -> (toolName: String, arguments: JSONValue)? {
        let method = message["method"]?.stringValue
        let params = message["params"] ?? .object([:])
        switch method {
        case "tools/call":
            let name = params["name"]?.stringValue ?? ""
            let args = params["arguments"] ?? .object([:])
            return (name, args)
        case "cua/driver/v1/exchange":
            let envelope = params["envelope"] ?? params
            let op = envelope["operation"]?.stringValue ?? ""
            let name = envelope["name"]?.stringValue ?? ""
            let effectiveName = op == "call" ? name : "cua/driver/v1/exchange:\(op)"
            let args = envelope["arguments"] ?? .object([:])
            return (effectiveName, args)
        default:
            return nil
        }
    }

    private func makePreSendCheck(toolName: String, arguments: JSONValue) -> (@Sendable () -> UpstreamError?) {
        let paused = isPausedChecker
        let dispatchGuard = toolDispatchGuard
        return {
            if paused?() == true {
                return .paused
            }
            return dispatchGuard?(toolName, arguments)
        }
    }

    private func reclaimTerminatedGenerationIfNeeded() {
        guard activeGeneration > 0 else { return }
        let staleGen = activeGeneration
        let reason = runtime.reason(forGeneration: staleGen)
        guard reason != .active else { return }
        // abortImmediatelyForPause() 後の遅延タスクより先に次要求が Actor へ入った場合でも、
        // 停止済み世代を即座に回収して新世代の起動・再初期化へ進められるようにする。
        if lastInitializeMessage != nil && (process != nil || reason != .closed) {
            needsReinitialize = true
        }
        reinitializeTask?.cancel()
        reinitializeTask = nil
        reinitializeToken = nil
        try? stdinHandle?.close()
        stdinHandle = nil
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        process = nil
        readTask?.cancel()
        readTask = nil
        failPendingForTerminatedGeneration(staleGen)
    }

    public func ensureStartedAfterStop() async throws {
        // 旧世代および共有デーモンを共有する全セッションの停止確認完了を待ってから再起動する
        while true {
            let needLocal = runtime.hasPendingStopConfirmation()
            let sharedKey = sharedDaemonKey
            let needShared = sharedKey.map { SharedDaemonPauseCoordinator.shared.isStopping(forKey: $0) } ?? false
            if !needLocal && !needShared {
                break
            }
            if needLocal {
                await runtime.waitForPendingStopConfirmations()
            }
            if needShared, let sharedKey {
                await SharedDaemonPauseCoordinator.shared.waitIfStopping(forKey: sharedKey)
            }
        }
        if isClosed {
            throw UpstreamError.closed
        }
        try ensureStarted()
    }

    public func ensureStarted() throws {
        if isClosed {
            throw UpstreamError.closed
        }
        if runtime.hasPendingStopConfirmation()
            || (sharedDaemonKey.map { SharedDaemonPauseCoordinator.shared.isStopping(forKey: $0) } ?? false)
        {
            throw UpstreamError.paused
        }
        reclaimTerminatedGenerationIfNeeded()
        if let proc = process {
            if proc.isRunning {
                return
            }
            let deadGen = activeGeneration
            // 直前に外部要因（共有デーモン停止・クラッシュ等）で死亡済みだった場合は
            // handleEOF より先に ensureStarted() が到達しても再初期化を予約し直す
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            runtime.clearActiveIfGeneration(deadGen)
            try? stdinHandle?.close()
            stdinHandle = nil
            process = nil
            readTask?.cancel()
            readTask = nil
            failPendingForTerminatedGeneration(deadGen)
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executablePath)
        proc.arguments = arguments

        let inPipe = Pipe()
        let outPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        // stdout の JSON-RPC ストリームを汚さないよう stderr は親の stderr へ流す
        proc.standardError = FileHandle.standardError

        try proc.run()
        let writeHandle = inPipe.fileHandleForWriting
        // 非同期パイプ書き込み中に子プロセスが終了しても SIGPIPE (13) で親が落ちないよう抑止する
        _ = Self.ignoreSigPipeOnce
        _ = Darwin.fcntl(writeHandle.fileDescriptor, F_SETNOSIGPIPE, 1)
        self.process = proc
        self.stdinHandle = writeHandle
        let readerStop = ReaderStopHandle()
        let gen = self.runtime.setActive(process: proc, stdinHandle: writeHandle, readerStop: readerStop)
        self.activeGeneration = gen

        let outHandle = outPipe.fileHandleForReading
        let (stream, continuation) = AsyncStream<Data>.makeStream()

        // 世代ごとに独立したシリアルキュー＋終了シグナル付き poll を使い、
        // 旧世代の子孫プロセスが stdout を保持していても新世代の読み取りをブロックしない。
        let genReaderQueue = DispatchQueue(
            label: "io.github.kamihicouki.cua-sky-bridge.upstream-reader.\(gen)",
            qos: .userInitiated
        )
        genReaderQueue.async {
            defer {
                readerStop?.closeFDs()
                try? outHandle.close()
                continuation.finish()
            }
            var buffer = Data()
            var readBuf = [UInt8](repeating: 0, count: 8192)
            let outFD = outHandle.fileDescriptor
            while true {
                if let readerStop, readerStop.isStopped {
                    break
                }
                var fds: [pollfd]
                if let readerStop {
                    fds = [
                        pollfd(fd: outFD, events: Int16(POLLIN), revents: 0),
                        pollfd(fd: readerStop.pollFD, events: Int16(POLLIN), revents: 0),
                    ]
                } else {
                    fds = [
                        pollfd(fd: outFD, events: Int16(POLLIN), revents: 0),
                    ]
                }
                let rc = Darwin.poll(&fds, nfds_t(fds.count), -1)
                if rc < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if let readerStop,
                   fds.count > 1,
                   (fds[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 || readerStop.isStopped
                {
                    break
                }
                let outRevents = fds[0].revents
                if (outRevents & Int16(POLLIN)) != 0 {
                    let n = Darwin.read(outFD, &readBuf, readBuf.count)
                    if n > 0 {
                        buffer.append(readBuf, count: n)
                        while let nlIndex = buffer.firstIndex(of: 0x0A) {
                            let lineData = buffer.subdata(in: 0..<nlIndex)
                            buffer.removeSubrange(0...nlIndex)
                            let trimmed = lineData.filter { $0 != 0x0D }
                            if !trimmed.isEmpty {
                                continuation.yield(Data(trimmed))
                            }
                        }
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        break
                    }
                } else if (outRevents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    break
                }
            }
            let remaining = Data(buffer.filter { $0 != 0x0D })
            if !remaining.isEmpty && !(readerStop?.isStopped ?? false) {
                continuation.yield(remaining)
            }
        }

        self.readTask = Task { [weak self] in
            for await line in stream {
                await self?.handleIncomingLine(line, forGeneration: gen)
            }
            await self?.handleEOF(forGeneration: gen)
        }
    }

    /// 内部オーケストレーション用に上流の `tools/call` を呼び出す
    public func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
        let preSendCheck = makePreSendCheck(toolName: name, arguments: arguments)
        if let err = preSendCheck() {
            throw err
        }
        try await ensureInitializedIfNeeded()
        if let err = preSendCheck() {
            throw err
        }
        let params: JSONValue = .object([
            "name": .string(name),
            "arguments": arguments,
        ])
        let resp = try await sendInternalRequest(method: "tools/call", params: params, preSendCheck: preSendCheck)
        if let err = resp["error"] {
            let code = err["code"]?.intValue ?? -32000
            let msg = err["message"]?.stringValue ?? "Upstream tool call failed"
            throw UpstreamError.rpcError(code: code, message: msg)
        }
        guard let result = resp["result"] else {
            throw UpstreamError.invalidResponse("missing result field")
        }
        return result
    }

    /// クライアントからの JSON-RPC リクエストをそのまま上流へ転送して応答を返す
    public func forwardRequest(_ message: JSONValue) async throws -> JSONValue {
        guard var obj = message.objectValue, let origID = obj["id"] else {
            throw UpstreamError.invalidResponse("request missing id")
        }
        let method = obj["method"]?.stringValue
        let preSendCheck = Self.extractDispatchedTool(from: message).map {
            makePreSendCheck(toolName: $0.toolName, arguments: $0.arguments)
        }
        if let err = preSendCheck?() {
            throw err
        }
        if method == "initialize" {
            lastInitializeMessage = message
            needsReinitialize = false
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
        } else {
            try await ensureInitializedIfNeeded()
            if let err = preSendCheck?() {
                throw err
            }
        }
        try await ensureStartedAfterStop()
        if let err = preSendCheck?() {
            throw err
        }

        // クライアント側 ID が内部プレフィックスと衝突する稀なケースを回避する
        let transportID: JSONValue
        if let s = origID.stringValue, s.hasPrefix(Self.internalPrefix) {
            internalCounter += 1
            transportID = .string("__sky_client_\(internalCounter)_\(s)")
        } else {
            transportID = origID
        }
        obj["id"] = transportID

        let shouldRejectIfPaused = (method == "tools/call" || method == "cua/driver/v1/exchange")
        let rawResponse = try await sendAndAwait(
            id: transportID,
            payload: .object(obj),
            rejectIfPaused: shouldRejectIfPaused,
            preSendCheck: preSendCheck
        )
        guard var respObj = rawResponse.objectValue else {
            return rawResponse
        }
        respObj["id"] = origID
        return .object(respObj)
    }

    /// 応答不要の JSON-RPC 通知を上流へ送信する
    public func sendNotification(_ message: JSONValue) async throws {
        let method = message["method"]?.stringValue
        let isInitializedNotification = (method == "notifications/initialized")
        if isInitializedNotification {
            lastInitializedNotification = message
            // 一時停止中でも新規クライアントの initialize は通すため、稼働中プロセスへの
            // notifications/initialized 転送を止めると再開後に not_initialized のままになる。
            if process != nil, runtime.currentStdinHandle() != nil {
                try await writeLine(message, allowWhilePaused: true)
                return
            }
            if isPausedChecker?() == true {
                throw UpstreamError.paused
            }
            try await ensureStartedAfterStop()
            try await writeLine(message, allowWhilePaused: true)
            return
        }
        if isPausedChecker?() == true {
            throw UpstreamError.paused
        }
        try await ensureStartedAfterStop()
        try await writeLine(message, allowWhilePaused: false)
    }

    /// 個別セッション切断・ブロック時に共有デーモン停止を発火させず、当該上流子プロセスと stdin だけを即時終了・停止確認する
    nonisolated public func abortImmediatelyForDisconnect() {
        let res = runtime.terminateAndCloseStdin(
            reason: .closed,
            isExternalDaemonProxy: false
        )
        let stopTask = runtime.ensureDisconnectStopTask(
            fallbackProcess: res.terminatedProcess,
            stopHandler: directChildStopHandler
        )
        Task {
            if let stopTask {
                await stopTask.value
            }
            await self.close()
        }
    }

    /// Actor が書き込み等で占有されていても待機せずに上流子プロセスを即時終了し、終了前に中断理由を確定する
    nonisolated public func abortImmediatelyForPause() {
        let res = runtime.terminateAndCloseStdin(
            reason: .paused,
            isExternalDaemonProxy: isExternalDaemonProxy
        )
        if res.shouldConfirmStop {
            dispatchStopConfirmation(
                forGeneration: res.generation,
                terminatedProcess: res.terminatedProcess,
                useSharedDaemonPause: isExternalDaemonProxy
            )
        }
        Task { await self.abortForPause(targetGeneration: res.generation, callerSawActive: res.hadActive) }
    }

    /// 読み取り専用モードへの切替時に実行中の上流操作を即時中断する（クライアント個別ルール時は共有デーモンを止めない）
    nonisolated public func abortImmediatelyForReadOnly(stopSharedDaemon: Bool) {
        let useSharedDaemon = isExternalDaemonProxy && stopSharedDaemon
        let res = runtime.terminateAndCloseStdin(
            reason: .readOnlyAborted,
            isExternalDaemonProxy: useSharedDaemon
        )
        if res.shouldConfirmStop {
            dispatchStopConfirmation(
                forGeneration: res.generation,
                terminatedProcess: res.terminatedProcess,
                useSharedDaemonPause: useSharedDaemon
            )
        }
        Task { await self.abortForPause(targetGeneration: res.generation, callerSawActive: res.hadActive) }
    }

    /// 緊急一時停止時に実行中の上流子プロセスを即座に終了し、再開時の透過再起動に備える
    public func abortForPause() {
        let res = runtime.terminateAndCloseStdin(
            reason: .paused,
            isExternalDaemonProxy: isExternalDaemonProxy
        )
        let procToConfirm = res.terminatedProcess ?? process
        if res.shouldConfirmStop {
            dispatchStopConfirmation(
                forGeneration: res.generation,
                terminatedProcess: procToConfirm,
                useSharedDaemonPause: isExternalDaemonProxy
            )
        }
        abortForPause(targetGeneration: res.generation, callerSawActive: res.hadActive)
    }

    nonisolated private func dispatchStopConfirmation(
        forGeneration gen: UInt64,
        terminatedProcess: Process?,
        useSharedDaemonPause: Bool
    ) {
        let exePath = executablePath
        let sockPath = proxySocketPath
        let proxyHandler = daemonPauseHandler
        let directHandler = directChildStopHandler
        if useSharedDaemonPause, let daemonKey = sharedDaemonKey {
            SharedDaemonPauseCoordinator.shared.beginOrJoinStop(
                forKey: daemonKey,
                run: { proxyHandler(exePath, sockPath) },
                onComplete: { [weak self, runtime] outcome in
                    runtime.resolveDaemonPause(forGeneration: gen, confirmed: outcome.confirmed, detail: outcome.detail)
                    Task { await self?.completeDaemonPause(forGeneration: gen, confirmed: outcome.confirmed, detail: outcome.detail) }
                }
            )
            return
        }
        let procBox = UncheckedSendableBox(value: terminatedProcess)
        Task.detached(priority: .userInitiated) { [weak self, runtime] in
            let outcome: (confirmed: Bool, detail: String) = if useSharedDaemonPause {
                proxyHandler(exePath, sockPath)
            } else {
                directHandler(procBox.value)
            }
            runtime.resolveDaemonPause(forGeneration: gen, confirmed: outcome.confirmed, detail: outcome.detail)
            await self?.completeDaemonPause(forGeneration: gen, confirmed: outcome.confirmed, detail: outcome.detail)
        }
    }

    private static func confirmDirectChildTermination(_ process: Process?) -> (confirmed: Bool, detail: String) {
        guard let proc = process else {
            return (true, "no running child process")
        }
        let pid = proc.processIdentifier
        func isTerminated() -> Bool {
            !proc.isRunning || (pid > 0 && Darwin.kill(pid, 0) != 0 && errno == ESRCH)
        }

        // 1) SIGTERM 後の自然終了を最大 0.3 秒待つ
        for _ in 0..<20 {
            if isTerminated() {
                return (true, "upstream child exited after SIGTERM (pid=\(pid))")
            }
            Thread.sleep(forTimeInterval: 0.015)
        }

        // 2) SIGTERM を無視する子プロセスへ SIGKILL を送り、最大 0.5 秒で終了確認する
        if pid > 0 {
            _ = Darwin.kill(pid, SIGKILL)
        }
        for _ in 0..<25 {
            if isTerminated() {
                return (true, "upstream child killed with SIGKILL (pid=\(pid))")
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        return (false, "upstream child pid \(pid) still running after SIGKILL")
    }

    private func completeDaemonPause(forGeneration gen: UInt64, confirmed: Bool, detail: String) {
        guard !isClosed else { return }
        if lastInitializeMessage != nil && gen == activeGeneration {
            needsReinitialize = true
        }
        let err: UpstreamError
        switch runtime.reason(forGeneration: gen) {
        case .readOnlyPendingStop, .readOnlyAborted, .readOnlyUnconfirmed:
            err = .readOnlyAborted(stopConfirmed: confirmed, detail: detail)
        default:
            err = confirmed ? .paused : .pausedUnconfirmed(detail)
        }
        failPending(forGeneration: gen, error: err)
    }

    private func abortForPause(targetGeneration: UInt64, callerSawActive: Bool) {
        let currentReason = runtime.reason(forGeneration: targetGeneration)
        // 既に別世代のプロセスへ切り替わった後の遅延タスクなら現在のプロセスを触らず、旧世代の待機要求のみ解放する
        guard targetGeneration == activeGeneration else {
            switch currentReason {
            case .pausedPendingDaemonStop, .readOnlyPendingStop:
                break
            case .pausedUnconfirmed(let detail):
                failPending(forGeneration: targetGeneration, error: UpstreamError.pausedUnconfirmed(detail))
            case .readOnlyAborted:
                failPending(
                    forGeneration: targetGeneration,
                    error: UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
                )
            case .readOnlyUnconfirmed(let detail):
                failPending(
                    forGeneration: targetGeneration,
                    error: UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
                )
            case .closed:
                failPending(forGeneration: targetGeneration, error: UpstreamError.closed)
            case .paused, .active:
                failPending(forGeneration: targetGeneration, error: UpstreamError.paused)
            }
            return
        }
        let hadProcess = callerSawActive
            || process != nil
            || pendingRequests.values.contains(where: { $0.generation == targetGeneration })
            || currentReason != .active
        reinitializeTask?.cancel()
        reinitializeTask = nil
        reinitializeToken = nil
        try? stdinHandle?.close()
        stdinHandle = nil
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        process = nil
        readTask?.cancel()
        readTask = nil
        if lastInitializeMessage != nil && hadProcess {
            needsReinitialize = true
        }
        switch currentReason {
        case .pausedPendingDaemonStop, .readOnlyPendingStop:
            // 停止確認結果の確定後に completeDaemonPause が該当世代を解放する
            break
        case .pausedUnconfirmed(let detail):
            failPending(forGeneration: targetGeneration, error: UpstreamError.pausedUnconfirmed(detail))
        case .readOnlyAborted:
            failPending(
                forGeneration: targetGeneration,
                error: UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
            )
        case .readOnlyUnconfirmed(let detail):
            failPending(
                forGeneration: targetGeneration,
                error: UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
            )
        case .closed:
            failPending(forGeneration: targetGeneration, error: UpstreamError.closed)
        case .paused, .active:
            failPending(forGeneration: targetGeneration, error: UpstreamError.paused)
        }
    }

    public func close() async {
        let res = runtime.terminateAndCloseStdin(
            reason: .closed,
            isExternalDaemonProxy: false
        )
        let procToStop = res.terminatedProcess ?? process
        let stopTask = runtime.ensureDisconnectStopTask(
            fallbackProcess: procToStop,
            stopHandler: directChildStopHandler
        )
        if !isClosed {
            isClosed = true
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            try? stdinHandle?.close()
            stdinHandle = nil
            if let proc = process, proc.isRunning {
                proc.terminate()
            }
            process = nil
            readTask?.cancel()
            readTask = nil
        }
        if let stopTask {
            await stopTask.value
        }
        failAllPending(UpstreamError.closed)
    }

    private func ensureInitializedIfNeeded() async throws {
        while true {
            try await ensureStartedAfterStop()
            if let existingTask = reinitializeTask {
                try await existingTask.value
                continue
            }
            guard needsReinitialize, let initMsg = lastInitializeMessage else {
                return
            }
            needsReinitialize = false
            let token = UUID()
            reinitializeToken = token
            let task = Task { [weak self] in
                guard let self else { throw UpstreamError.closed }
                do {
                    try await self.performReinitialize(initMsg: initMsg)
                    await self.completeReinitialize(token: token, failed: false)
                } catch {
                    await self.completeReinitialize(token: token, failed: true)
                    throw error
                }
            }
            reinitializeTask = task
            try await task.value
            return
        }
    }

    private func completeReinitialize(token: UUID, failed: Bool) {
        guard reinitializeToken == token else { return }
        reinitializeTask = nil
        reinitializeToken = nil
        if failed && !isClosed && lastInitializeMessage != nil {
            needsReinitialize = true
        }
    }

    private func performReinitialize(initMsg: JSONValue) async throws {
        try await ensureStartedAfterStop()
        var obj = initMsg.objectValue ?? [:]
        internalCounter += 1
        let reinitID: JSONValue = .string("\(Self.internalPrefix)reinit_\(internalCounter)")
        obj["id"] = reinitID
        let resp = try await sendAndAwait(id: reinitID, payload: .object(obj))
        if let err = resp["error"], err != .null {
            let code = err["code"]?.intValue ?? -32000
            let msg = err["message"]?.stringValue ?? "Upstream reinitialize failed"
            throw UpstreamError.rpcError(code: code, message: msg)
        }
        guard let result = resp["result"], result != .null else {
            throw UpstreamError.invalidResponse("reinitialize response missing result field")
        }
        if let notif = lastInitializedNotification {
            try await writeLine(notif, allowWhilePaused: true)
        }
    }

    // MARK: - Private

    private func sendInternalRequest(
        method: String,
        params: JSONValue,
        preSendCheck: (@Sendable () -> UpstreamError?)? = nil
    ) async throws -> JSONValue {
        try await ensureStartedAfterStop()
        if let err = preSendCheck?() {
            throw err
        }
        if isPausedChecker?() == true {
            throw UpstreamError.paused
        }
        internalCounter += 1
        let id: JSONValue = .string("\(Self.internalPrefix)\(internalCounter)")
        let req: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": id,
            "method": .string(method),
            "params": params,
        ])
        return try await sendAndAwait(id: id, payload: req, rejectIfPaused: true, preSendCheck: preSendCheck)
    }

    private func captureActiveGeneration() throws -> UInt64 {
        guard let (_, gen) = runtime.currentStdinHandle() else {
            let reason = runtime.reason(forGeneration: activeGeneration)
            switch reason {
            case .paused, .pausedPendingDaemonStop, .pausedUnconfirmed:
                throw UpstreamError.paused
            case .readOnlyPendingStop, .readOnlyAborted:
                throw UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
            case .readOnlyUnconfirmed(let detail):
                throw UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
            case .closed:
                throw UpstreamError.closed
            case .active:
                if isClosed {
                    throw UpstreamError.closed
                }
                throw UpstreamError.processNotRunning
            }
        }
        return gen
    }

    private func validateActiveHandleAfterAcquire(
        expectedGeneration expectedGen: UInt64,
        payload: JSONValue,
        rejectIfPaused: Bool,
        preSendCheck: (@Sendable () -> UpstreamError?)? = nil
    ) throws -> (FileHandle, Data) {
        try Task.checkCancellation()
        if let err = preSendCheck?() {
            throw err
        }
        if rejectIfPaused, isPausedChecker?() == true {
            throw UpstreamError.paused
        }
        let expectedReason = runtime.reason(forGeneration: expectedGen)
        switch expectedReason {
        case .paused, .pausedPendingDaemonStop, .pausedUnconfirmed:
            throw UpstreamError.paused
        case .readOnlyPendingStop, .readOnlyAborted:
            throw UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
        case .readOnlyUnconfirmed(let detail):
            throw UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
        case .closed:
            throw UpstreamError.closed
        case .active:
            if isClosed {
                throw UpstreamError.closed
            }
        }
        guard let (activeHandle, activeGen) = runtime.currentStdinHandle(),
              activeGen == expectedGen else {
            throw UpstreamError.processNotRunning
        }
        var data = try payload.serializedData()
        data.append(0x0A)
        return (activeHandle, data)
    }

    private func sendAndAwait(
        id: JSONValue,
        payload: JSONValue,
        rejectIfPaused: Bool = false,
        preSendCheck: (@Sendable () -> UpstreamError?)? = nil
    ) async throws -> JSONValue {
        if let sharedKey = sharedDaemonKey {
            await SharedDaemonPauseCoordinator.shared.waitIfStopping(forKey: sharedKey)
            if isClosed {
                throw UpstreamError.closed
            }
            if let err = preSendCheck?() {
                throw err
            }
            if rejectIfPaused, isPausedChecker?() == true {
                throw UpstreamError.paused
            }
        }
        let key = Self.idKey(id)
        let expectedGen = try captureActiveGeneration()
        await writeGate.acquire()

        let handle: FileHandle
        let writePayload: Data
        do {
            (handle, writePayload) = try validateActiveHandleAfterAcquire(
                expectedGeneration: expectedGen,
                payload: payload,
                rejectIfPaused: rejectIfPaused,
                preSendCheck: preSendCheck
            )
            if rejectIfPaused {
                if let toolState = runtime.tryBeginInFlightToolRequest(forGeneration: expectedGen) {
                    switch toolState {
                    case .active:
                        break
                    case .paused, .pausedPendingDaemonStop, .pausedUnconfirmed:
                        throw UpstreamError.paused
                    case .readOnlyPendingStop, .readOnlyAborted:
                        throw UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
                    case .readOnlyUnconfirmed(let detail):
                        throw UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
                    case .closed:
                        throw UpstreamError.closed
                    }
                } else {
                    throw UpstreamError.processNotRunning
                }
            }
        } catch {
            writeGate.release()
            throw error
        }

        return try await withCheckedThrowingContinuation { continuation in
            pendingRequests[key] = PendingRequestEntry(
                generation: expectedGen,
                isToolCall: rejectIfPaused,
                continuation: continuation
            )
            writerQueue.async { [weak self, writeGate] in
                defer { writeGate.release() }
                do {
                    try handle.write(contentsOf: writePayload)
                } catch {
                    Task { await self?.failPendingIfPresent(key: key, error: error, forGeneration: expectedGen) }
                }
            }
        }
    }

    private func writeLine(_ message: JSONValue, allowWhilePaused: Bool = false) async throws {
        let expectedGen = try captureActiveGeneration()
        await writeGate.acquire()
        defer { writeGate.release() }

        let (handle, writePayload) = try validateActiveHandleAfterAcquire(
            expectedGeneration: expectedGen,
            payload: message,
            rejectIfPaused: !allowWhilePaused
        )
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            writerQueue.async { [runtime] in
                do {
                    try handle.write(contentsOf: writePayload)
                    continuation.resume()
                } catch {
                    switch runtime.reason(forGeneration: expectedGen) {
                    case .paused, .pausedPendingDaemonStop:
                        continuation.resume(throwing: UpstreamError.paused)
                    case .pausedUnconfirmed(let detail):
                        continuation.resume(throwing: UpstreamError.pausedUnconfirmed(detail))
                    case .readOnlyPendingStop, .readOnlyAborted:
                        continuation.resume(throwing: UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active"))
                    case .readOnlyUnconfirmed(let detail):
                        continuation.resume(throwing: UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail))
                    case .closed:
                        continuation.resume(throwing: UpstreamError.closed)
                    case .active:
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }

    private func failPendingIfPresent(key: String, error: Error, forGeneration gen: UInt64) {
        let effectiveError: Error
        switch runtime.reason(forGeneration: gen) {
        case .pausedPendingDaemonStop, .readOnlyPendingStop:
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            // デーモン／子プロセス停止の成否確定時に completeDaemonPause が解放する
            return
        case .paused:
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            effectiveError = UpstreamError.paused
        case .pausedUnconfirmed(let detail):
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            effectiveError = UpstreamError.pausedUnconfirmed(detail)
        case .readOnlyAborted:
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            effectiveError = UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active")
        case .readOnlyUnconfirmed(let detail):
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            effectiveError = UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail)
        case .closed:
            if runtime.isDisconnectStopPending() {
                return
            }
            effectiveError = UpstreamError.closed
        case .active:
            effectiveError = error
        }
        if let entry = pendingRequests.removeValue(forKey: key) {
            if entry.isToolCall {
                runtime.decrementInFlightToolRequest(forGeneration: entry.generation)
            }
            entry.continuation.resume(throwing: effectiveError)
        }
    }

    private func handleIncomingLine(_ data: Data, forGeneration gen: UInt64) {
        guard gen == activeGeneration,
              let parsed = try? JSONValue.parse(data: data),
              let id = parsed["id"] else {
            return
        }
        let key = Self.idKey(id)
        if let entry = pendingRequests.removeValue(forKey: key) {
            if entry.isToolCall {
                runtime.decrementInFlightToolRequest(forGeneration: entry.generation)
            }
            entry.continuation.resume(returning: parsed)
        }
    }

    private func failPendingForTerminatedGeneration(_ gen: UInt64) {
        switch runtime.reason(forGeneration: gen) {
        case .pausedPendingDaemonStop, .readOnlyPendingStop:
            break
        case .paused:
            failPending(forGeneration: gen, error: UpstreamError.paused)
        case .pausedUnconfirmed(let detail):
            failPending(forGeneration: gen, error: UpstreamError.pausedUnconfirmed(detail))
        case .readOnlyAborted:
            failPending(forGeneration: gen, error: UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active"))
        case .readOnlyUnconfirmed(let detail):
            failPending(forGeneration: gen, error: UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail))
        case .closed:
            if runtime.isDisconnectStopPending() {
                return
            }
            failPending(forGeneration: gen, error: UpstreamError.closed)
        case .active:
            failPending(forGeneration: gen, error: UpstreamError.closed)
        }
    }

    private func handleEOF(forGeneration gen: UInt64) {
        guard gen == activeGeneration else {
            // 新世代の起動後に遅れて届いた旧世代 EOF でも、旧世代の待機中リクエストだけは解放する
            failPendingForTerminatedGeneration(gen)
            return
        }
        switch runtime.reason(forGeneration: gen) {
        case .pausedPendingDaemonStop, .readOnlyPendingStop:
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            process = nil
            stdinHandle = nil
            readTask = nil
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
        case .paused:
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            process = nil
            stdinHandle = nil
            readTask = nil
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            failPending(forGeneration: gen, error: UpstreamError.paused)
        case .pausedUnconfirmed(let detail):
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            process = nil
            stdinHandle = nil
            readTask = nil
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            failPending(forGeneration: gen, error: UpstreamError.pausedUnconfirmed(detail))
        case .readOnlyAborted:
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            process = nil
            stdinHandle = nil
            readTask = nil
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            failPending(forGeneration: gen, error: UpstreamError.readOnlyAborted(stopConfirmed: true, detail: "read-only mode active"))
        case .readOnlyUnconfirmed(let detail):
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            process = nil
            stdinHandle = nil
            readTask = nil
            if lastInitializeMessage != nil {
                needsReinitialize = true
            }
            failPending(forGeneration: gen, error: UpstreamError.readOnlyAborted(stopConfirmed: false, detail: detail))
        case .closed:
            if runtime.isDisconnectStopPending() {
                return
            }
            failPending(forGeneration: gen, error: UpstreamError.closed)
        case .active:
            // 他セッションの緊急停止による共有デーモン終了等でアイドル上流プロセスが巻き添え終了した場合も、
            // 死亡世代を確実に回収し次回要求で initialize + notifications/initialized を再送させる。
            runtime.clearActiveIfGeneration(gen)
            reinitializeTask?.cancel()
            reinitializeTask = nil
            reinitializeToken = nil
            try? stdinHandle?.close()
            stdinHandle = nil
            process = nil
            readTask?.cancel()
            readTask = nil
            if lastInitializeMessage != nil && !isClosed {
                needsReinitialize = true
            }
            failPending(forGeneration: gen, error: UpstreamError.closed)
        }
    }

    private func failPending(forGeneration gen: UInt64, error: Error) {
        let matchingKeys = pendingRequests.compactMap { key, entry in
            entry.generation == gen ? key : nil
        }
        for key in matchingKeys {
            if let entry = pendingRequests.removeValue(forKey: key) {
                if entry.isToolCall {
                    runtime.decrementInFlightToolRequest(forGeneration: entry.generation)
                }
                entry.continuation.resume(throwing: error)
            }
        }
    }

    private func failAllPending(_ error: Error) {
        let waiting = pendingRequests
        pendingRequests.removeAll()
        for (_, entry) in waiting {
            if entry.isToolCall {
                runtime.decrementInFlightToolRequest(forGeneration: entry.generation)
            }
            entry.continuation.resume(throwing: error)
        }
    }

    static func defaultDaemonPauseHandler(
        executablePath: String,
        socketPath: String?
    ) -> (confirmed: Bool, detail: String) {
        var socketArgs: [String] = []
        if let socketPath, !socketPath.isEmpty {
            socketArgs = ["--socket", socketPath]
        }

        // 1) 公式セッション認可・実行を即座に取り消す
        _ = runBoundedCommand(
            executablePath: executablePath,
            arguments: ["revoke", "--all"] + socketArgs,
            timeoutSeconds: 1.0,
            captureOutput: false
        )

        // 2) デーモンの稼働状態と PID を確認する
        let statusRes = runBoundedCommand(
            executablePath: executablePath,
            arguments: ["status"] + socketArgs,
            timeoutSeconds: 1.0,
            captureOutput: true
        )
        if statusRes.timedOut || !statusRes.launched {
            return (false, "cua-driver status timed out or failed")
        }
        let lowerOut = statusRes.output.lowercased()
        if lowerOut.contains("not running") {
            return (true, "daemon not running")
        }
        guard let pid = parseDaemonPID(from: statusRes.output) else {
            return (false, "unable to parse daemon pid from cua-driver status")
        }

        // 3) 対象 PID 指定で安全に停止を要求する
        _ = runBoundedCommand(
            executablePath: executablePath,
            arguments: ["stop", "--expected-pid", String(pid)] + socketArgs,
            timeoutSeconds: 1.5,
            captureOutput: false
        )

        // 4) 最大 1.5 秒かけてプロセス消滅を確認する
        for _ in 0..<30 {
            if Darwin.kill(pid_t(pid), 0) != 0, errno == ESRCH {
                return (true, "daemon stopped (pid=\(pid))")
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        if Darwin.kill(pid_t(pid), 0) != 0, errno == ESRCH {
            return (true, "daemon stopped (pid=\(pid))")
        }
        return (false, "daemon pid \(pid) still running after cua-driver stop")
    }

    private static func parseDaemonPID(from statusOutput: String) -> Int32? {
        guard let regex = try? NSRegularExpression(pattern: #"pid:\s*(\d+)"#, options: [.caseInsensitive]) else {
            return nil
        }
        let range = NSRange(statusOutput.startIndex..<statusOutput.endIndex, in: statusOutput)
        guard let match = regex.firstMatch(in: statusOutput, options: [], range: range),
              match.numberOfRanges >= 2,
              let pidRange = Range(match.range(at: 1), in: statusOutput),
              let pid = Int32(statusOutput[pidRange]),
              pid > 0
        else {
            return nil
        }
        return pid
    }

    private static func runBoundedCommand(
        executablePath: String,
        arguments: [String],
        timeoutSeconds: TimeInterval,
        captureOutput: Bool
    ) -> (launched: Bool, timedOut: Bool, exitCode: Int32, output: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executablePath)
        proc.arguments = arguments
        proc.standardInput = FileHandle.nullDevice

        final class OutputBuffer: @unchecked Sendable {
            private let lock = NSLock()
            private var data = Data()
            private let maxBytes = 65_536
            func append(_ chunk: Data) {
                guard !chunk.isEmpty else { return }
                lock.withLock {
                    guard data.count < maxBytes else { return }
                    let remaining = maxBytes - data.count
                    if chunk.count <= remaining {
                        data.append(chunk)
                    } else {
                        data.append(chunk.prefix(remaining))
                    }
                }
            }
            func finish() -> String {
                lock.withLock { String(data: data, encoding: .utf8) ?? "" }
            }
        }

        final class TerminationBox: @unchecked Sendable {
            private let lock = NSLock()
            private var status: Int32?
            func set(_ status: Int32) {
                lock.withLock { self.status = status }
            }
            func get() -> Int32? {
                lock.withLock { status }
            }
        }

        let outBuf = OutputBuffer()
        var outPipe: Pipe? = nil
        if captureOutput {
            let pipe = Pipe()
            outPipe = pipe
            proc.standardOutput = pipe
            proc.standardError = pipe
            pipe.fileHandleForReading.readabilityHandler = { handle in
                let chunk = handle.availableData
                if !chunk.isEmpty {
                    outBuf.append(chunk)
                }
            }
        } else {
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
        }

        let exitBox = TerminationBox()
        let sema = DispatchSemaphore(value: 0)
        proc.terminationHandler = { finishedProc in
            exitBox.set(finishedProc.terminationStatus)
            sema.signal()
        }

        do {
            try proc.run()
        } catch {
            outPipe?.fileHandleForReading.readabilityHandler = nil
            return (false, false, -1, "")
        }

        let timedOut = (sema.wait(timeout: .now() + timeoutSeconds) == .timedOut)
        var exited = !timedOut
        if timedOut {
            if proc.isRunning {
                proc.terminate()
            }
            exited = (sema.wait(timeout: .now() + 0.2) == .success)
            if !exited, proc.isRunning {
                _ = Darwin.kill(proc.processIdentifier, SIGKILL)
                exited = (sema.wait(timeout: .now() + 0.1) == .success)
            }
        }

        if let pipe = outPipe {
            pipe.fileHandleForReading.readabilityHandler = nil
            if !timedOut && exited {
                let fd = pipe.fileHandleForReading.fileDescriptor
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                if Darwin.poll(&pfd, 1, 0) > 0, (pfd.revents & Int16(POLLIN)) != 0 {
                    let flags = Darwin.fcntl(fd, F_GETFL)
                    if flags >= 0 {
                        _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
                    }
                    var buf = [UInt8](repeating: 0, count: 4096)
                    var totalRead = 0
                    while totalRead < 65_536 {
                        let n = Darwin.read(fd, &buf, buf.count)
                        if n > 0 {
                            outBuf.append(Data(buf[0..<n]))
                            totalRead += n
                        } else {
                            break
                        }
                    }
                }
            }
            try? pipe.fileHandleForReading.close()
        }
        return (true, timedOut, exitBox.get() ?? -1, outBuf.finish())
    }

    private static func idKey(_ id: JSONValue) -> String {
        switch id {
        case .string(let s): return "s:\(s)"
        case .int(let i): return "i:\(i)"
        case .double(let d): return "d:\(d)"
        case .null: return "null"
        default: return (try? id.serializedString()) ?? "other"
        }
    }
}
