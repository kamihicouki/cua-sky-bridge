import Foundation

public enum UpstreamError: Error, CustomStringConvertible, Sendable {
    case processNotRunning
    case invalidResponse(String)
    case rpcError(code: Int, message: String)
    case closed

    public var description: String {
        switch self {
        case .processNotRunning:
            return "上流の cua-driver プロセスが起動していません"
        case .invalidResponse(let detail):
            return "上流からの不正な応答: \(detail)"
        case .rpcError(let code, let message):
            return "上流 RPC エラー (\(code)): \(message)"
        case .closed:
            return "上流の接続が閉じられました"
        }
    }
}

/// 上流の `cua-driver mcp` 子プロセスとの stdio JSON-RPC 通信を管理・多重化する Actor
/// パイプからのブロッキング読み取りは専用 DispatchQueue 上で行い、協調スレッドプールを占有しない。
public actor UpstreamProcessSession: UpstreamCaller {
    private let executablePath: String
    private let arguments: [String]
    private var process: Process?
    private var stdinHandle: FileHandle?
    private var readTask: Task<Void, Never>?
    private let readerQueue = DispatchQueue(
        label: "io.github.kamihicouki.cua-sky-bridge.upstream-reader",
        qos: .userInitiated
    )

    private var internalCounter: UInt64 = 0
    private var pendingRequests: [String: CheckedContinuation<JSONValue, Error>] = [:]
    private var isClosed = false

    private static let internalPrefix = "__sky_internal_"

    public init(executablePath: String, arguments: [String] = ["mcp"]) {
        self.executablePath = executablePath
        self.arguments = arguments
    }

    public func ensureStarted() throws {
        if isClosed {
            throw UpstreamError.closed
        }
        if let proc = process, proc.isRunning {
            return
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
        self.process = proc
        self.stdinHandle = inPipe.fileHandleForWriting

        let outHandle = outPipe.fileHandleForReading
        let (stream, continuation) = AsyncStream<Data>.makeStream()

        // ブロッキング availableData は専用シリアルキューで読み、順序を保って AsyncStream へ送出する
        readerQueue.async {
            var buffer = Data()
            while true {
                let chunk = outHandle.availableData
                if chunk.isEmpty {
                    break
                }
                buffer.append(chunk)
                while let nlIndex = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer.subdata(in: 0..<nlIndex)
                    buffer.removeSubrange(0...nlIndex)
                    let trimmed = lineData.filter { $0 != 0x0D }
                    if !trimmed.isEmpty {
                        continuation.yield(Data(trimmed))
                    }
                }
            }
            let remaining = Data(buffer.filter { $0 != 0x0D })
            if !remaining.isEmpty {
                continuation.yield(remaining)
            }
            continuation.finish()
        }

        self.readTask = Task { [weak self] in
            for await line in stream {
                await self?.handleIncomingLine(line)
            }
            await self?.handleEOF()
        }
    }

    /// 内部オーケストレーション用に上流の `tools/call` を呼び出す
    public func callTool(name: String, arguments: JSONValue) async throws -> JSONValue {
        let params: JSONValue = .object([
            "name": .string(name),
            "arguments": arguments,
        ])
        let resp = try await sendInternalRequest(method: "tools/call", params: params)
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
        try ensureStarted()

        // クライアント側 ID が内部プレフィックスと衝突する稀なケースを回避する
        let transportID: JSONValue
        if let s = origID.stringValue, s.hasPrefix(Self.internalPrefix) {
            internalCounter += 1
            transportID = .string("__sky_client_\(internalCounter)_\(s)")
        } else {
            transportID = origID
        }
        obj["id"] = transportID

        let rawResponse = try await sendAndAwait(id: transportID, payload: .object(obj))
        guard var respObj = rawResponse.objectValue else {
            return rawResponse
        }
        respObj["id"] = origID
        return .object(respObj)
    }

    /// 応答不要の JSON-RPC 通知を上流へ送信する
    public func sendNotification(_ message: JSONValue) throws {
        try ensureStarted()
        try writeLine(message)
    }

    public func close() {
        guard !isClosed else { return }
        isClosed = true
        try? stdinHandle?.close()
        stdinHandle = nil
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        process = nil
        readTask?.cancel()
        readTask = nil
        failAllPending(UpstreamError.closed)
    }

    // MARK: - Private

    private func sendInternalRequest(method: String, params: JSONValue) async throws -> JSONValue {
        try ensureStarted()
        internalCounter += 1
        let id: JSONValue = .string("\(Self.internalPrefix)\(internalCounter)")
        let req: JSONValue = .object([
            "jsonrpc": .string("2.0"),
            "id": id,
            "method": .string(method),
            "params": params,
        ])
        return try await sendAndAwait(id: id, payload: req)
    }

    private func sendAndAwait(id: JSONValue, payload: JSONValue) async throws -> JSONValue {
        let key = Self.idKey(id)
        return try await withCheckedThrowingContinuation { continuation in
            pendingRequests[key] = continuation
            do {
                try writeLine(payload)
            } catch {
                pendingRequests.removeValue(forKey: key)
                continuation.resume(throwing: error)
            }
        }
    }

    private func writeLine(_ message: JSONValue) throws {
        guard let handle = stdinHandle else {
            throw UpstreamError.processNotRunning
        }
        var data = try message.serializedData()
        data.append(0x0A)
        try handle.write(contentsOf: data)
    }

    private func handleIncomingLine(_ data: Data) {
        guard let parsed = try? JSONValue.parse(data: data),
              let id = parsed["id"] else {
            return
        }
        let key = Self.idKey(id)
        if let cont = pendingRequests.removeValue(forKey: key) {
            cont.resume(returning: parsed)
        }
    }

    private func handleEOF() {
        failAllPending(UpstreamError.closed)
    }

    private func failAllPending(_ error: Error) {
        let waiting = pendingRequests
        pendingRequests.removeAll()
        for (_, cont) in waiting {
            cont.resume(throwing: error)
        }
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
