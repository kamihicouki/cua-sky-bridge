import Foundation

/// `cua-sky-bridge mcp` 用の改行区切り JSON-RPC stdio トランスポート
public enum StdioTransport {
    public static func run(
        cuaBin: String,
        cuaArgs: [String] = ["mcp"],
        activityRegistry: ClientActivityRegistry = .shared
    ) async -> Int32 {
        let sessionID = "stdio-\(getpid())"
        let parentName = ClientActivityRegistry.processName(for: getppid())
        let upstream = UpstreamProcessSession(executablePath: cuaBin, arguments: cuaArgs)
        let multiplexer = BridgeMultiplexer(
            upstream: upstream,
            sessionID: sessionID,
            activityRegistry: activityRegistry
        )

        // 先に上流プロセスとの接続準備を検証する
        do {
            try await upstream.ensureStarted()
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
            clientName: parentName ?? "stdio-client"
        )
        defer {
            activityRegistry.unregister(sessionID: sessionID)
        }

        let input = FileHandle.standardInput
        let output = FileHandle.standardOutput
        var buffer = Data()

        while true {
            let chunk = input.availableData
            if chunk.isEmpty {
                break
            }
            buffer.append(chunk)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let rawLine = buffer.subdata(in: 0..<nl)
                buffer.removeSubrange(0...nl)
                let cleaned = Data(rawLine.filter { $0 != 0x0D })
                if cleaned.isEmpty { continue }
                await processLine(cleaned, multiplexer: multiplexer, output: output)
            }
        }

        let remaining = Data(buffer.filter { $0 != 0x0D })
        if !remaining.isEmpty {
            await processLine(remaining, multiplexer: multiplexer, output: output)
        }

        await multiplexer.close()
        return 0
    }

    private static func processLine(
        _ lineData: Data,
        multiplexer: BridgeMultiplexer,
        output: FileHandle
    ) async {
        let message: JSONValue
        do {
            message = try JSONValue.parse(data: lineData)
        } catch {
            let err = JSONRPC.error(id: .null, code: -32700, message: "Parse error: \(error)")
            if var data = try? err.serializedData() {
                data.append(0x0A)
                output.write(data)
            }
            return
        }

        if let reply = await multiplexer.handleMessage(message),
           var outData = try? reply.serializedData() {
            outData.append(0x0A)
            output.write(outData)
        }
    }
}
