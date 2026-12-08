import Darwin
import Foundation

/// `cua-sky-bridge mcp` 用の改行区切り JSON-RPC stdio トランスポート
public enum StdioTransport {
    private final class StopSignal: @unchecked Sendable {
        private let lock = NSLock()
        private var stopped = false

        var isStopped: Bool {
            lock.withLock { stopped }
        }

        func stop() {
            lock.withLock { stopped = true }
        }
    }

    /// 読み取りスレッドが消費側を追い越して無制限にメモリ蓄積するのを防ぐ有界バックプレッシャーゲート
    private final class BoundedSlotGate: @unchecked Sendable {
        private let condition = NSCondition()
        private let capacity: Int
        private var inFlight = 0
        private var closed = false

        init(capacity: Int = 64) {
            self.capacity = max(1, capacity)
        }

        func acquire() -> Bool {
            condition.lock()
            defer { condition.unlock() }
            while inFlight >= capacity && !closed {
                condition.wait()
            }
            guard !closed else { return false }
            inFlight += 1
            return true
        }

        func release() {
            condition.lock()
            inFlight = max(0, inFlight - 1)
            condition.signal()
            condition.unlock()
        }

        func close() {
            condition.lock()
            closed = true
            condition.broadcast()
            condition.unlock()
        }
    }

    public static func run(
        cuaBin: String,
        cuaArgs: [String] = ["mcp"],
        activityRegistry: ClientActivityRegistry = .shared,
        accessControl: AccessControlService = .shared,
        auditLog: AuditLogStore = .shared,
        inputFD: Int32 = STDIN_FILENO,
        outputHandle: FileHandle = .standardOutput,
        sessionIDOverride: String? = nil
    ) async -> Int32 {
        let sessionID = sessionIDOverride ?? "stdio-\(getpid())-\(UUID().uuidString.prefix(8).lowercased())"
        let parentPID = getppid()
        let parentName = ClientActivityRegistry.processName(for: parentPID)
        let initialName = parentName ?? "stdio-client"
        let initialKey = AccessControlService.makeVerifiedStdioClientKey(
            parentProcessName: parentName,
            parentPID: parentPID
        )
        let upstream = UpstreamProcessSession(
            executablePath: cuaBin,
            arguments: cuaArgs,
            isPausedChecker: {
                accessControl.currentState().globalExecutionMode == .paused
            }
        )
        let multiplexer = BridgeMultiplexer(
            upstream: upstream,
            sessionID: sessionID,
            transport: "stdio",
            initialClientKey: initialKey,
            initialClientName: initialName,
            activityRegistry: activityRegistry,
            accessControl: accessControl,
            auditLog: auditLog
        )

        // 共有デーモン停止確認中であれば完了を非同期待機したうえで、上流プロセスとの接続準備を検証する
        do {
            try await upstream.ensureStartedAfterStop()
        } catch {
            let msg = "cua-sky-bridge: failed to start upstream '\(cuaBin)': \(error)\n"
            FileHandle.standardError.write(Data(msg.utf8))
            return 1
        }

        activityRegistry.register(
            sessionID: sessionID,
            transport: "stdio",
            ownerPID: getpid(),
            parentProcessName: parentName,
            clientKey: initialKey,
            clientName: initialName
        )

        let stopSignal = StopSignal()
        let slotGate = BoundedSlotGate(capacity: 64)
        let lineStream = AsyncStream<Data> { continuation in
            let readThread = Thread {
                var buffer = Data()
                var temp = [UInt8](repeating: 0, count: 8192)
                var pfd = pollfd(fd: inputFD, events: Int16(POLLIN), revents: 0)

                while !stopSignal.isStopped {
                    pfd.revents = 0
                    let rc = Darwin.poll(&pfd, 1, 200)
                    if stopSignal.isStopped { break }
                    if rc < 0 {
                        if errno == EINTR { continue }
                        break
                    }
                    if rc == 0 {
                        continue
                    }
                    if (pfd.revents & Int16(POLLIN)) != 0 {
                        let n = Darwin.read(inputFD, &temp, temp.count)
                        if n <= 0 {
                            break
                        }
                        buffer.append(temp, count: n)
                        while let nl = buffer.firstIndex(of: 0x0A) {
                            let rawLine = buffer.subdata(in: 0..<nl)
                            buffer.removeSubrange(0...nl)
                            let cleaned = Data(rawLine.filter { $0 != 0x0D })
                            if !cleaned.isEmpty {
                                guard slotGate.acquire() else {
                                    stopSignal.stop()
                                    break
                                }
                                continuation.yield(cleaned)
                            }
                        }
                    } else if (pfd.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                        break
                    }
                }

                let remaining = Data(buffer.filter { $0 != 0x0D })
                if !remaining.isEmpty && !stopSignal.isStopped, slotGate.acquire() {
                    continuation.yield(remaining)
                }
                slotGate.close()
                continuation.finish()
            }
            readThread.name = "io.github.kamihicouki.cua-sky-bridge.stdio-reader"
            readThread.start()

            // アイドル状態でも実行中の上流待機でも、切断要求・ブロックルール・緊急停止を 200ms 以内に検知して即時解除/中断する
            Task.detached(priority: .utility) {
                while !stopSignal.isStopped {
                    let state = accessControl.currentState()
                    if state.disconnectedSessionIDs[sessionID] != nil
                        || state.rules[initialKey]?.decision == .deny
                    {
                        stopSignal.stop()
                        slotGate.close()
                        continuation.finish()
                        multiplexer.cancelInFlight()
                        await multiplexer.close()
                        break
                    }
                    multiplexer.abortInFlightIfPolicyChanged()
                    try? await Task.sleep(for: .milliseconds(200))
                }
            }
        }

        defer {
            stopSignal.stop()
            slotGate.close()
            activityRegistry.unregister(sessionID: sessionID)
        }

        for await lineData in lineStream {
            defer { slotGate.release() }
            if stopSignal.isStopped
                || accessControl.isSessionDisconnected(sessionID)
                || accessControl.currentState().rules[initialKey]?.decision == .deny
            {
                break
            }
            await processLine(lineData, multiplexer: multiplexer, output: outputHandle, stopSignal: stopSignal)
        }

        stopSignal.stop()
        slotGate.close()
        await multiplexer.close()
        return 0
    }

    private static func processLine(
        _ lineData: Data,
        multiplexer: BridgeMultiplexer,
        output: FileHandle,
        stopSignal: StopSignal
    ) async {
        guard !stopSignal.isStopped else { return }
        let message: JSONValue
        do {
            message = try JSONValue.parse(data: lineData)
        } catch {
            guard !stopSignal.isStopped else { return }
            let err = JSONRPC.error(id: .null, code: -32700, message: "Parse error: \(error)")
            if var data = try? err.serializedData() {
                data.append(0x0A)
                output.write(data)
            }
            return
        }

        if let reply = await multiplexer.handleMessage(message),
           !stopSignal.isStopped,
           var outData = try? reply.serializedData() {
            outData.append(0x0A)
            output.write(outData)
        }
    }
}
