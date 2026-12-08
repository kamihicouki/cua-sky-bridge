import Darwin
import Foundation

/// ツール実行およびブロックの監査ログ 1 件分（引数・画面画像等の機密は記録しない）
public struct AuditLogEntry: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let timestamp: Date
    public let sessionID: String
    public let transport: String
    public let clientKey: String
    public let clientName: String
    public let toolName: String
    public let durationMs: Int
    public let outcome: String
    public let detail: String?

    public init(
        id: String = UUID().uuidString.lowercased(),
        timestamp: Date = Date(),
        sessionID: String,
        transport: String,
        clientKey: String,
        clientName: String,
        toolName: String,
        durationMs: Int,
        outcome: String,
        detail: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.sessionID = sessionID
        self.transport = transport
        self.clientKey = clientKey
        self.clientName = clientName
        self.toolName = toolName
        self.durationMs = durationMs
        self.outcome = outcome
        self.detail = detail
    }

    public func toJSON() -> JSONValue {
        let iso = ISO8601DateFormatter()
        var obj: [String: JSONValue] = [
            "id": .string(id),
            "timestamp": .string(iso.string(from: timestamp)),
            "session_id": .string(sessionID),
            "transport": .string(transport),
            "client_key": .string(clientKey),
            "client_name": .string(clientName),
            "tool_name": .string(toolName),
            "duration_ms": .int(Int64(durationMs)),
            "outcome": .string(outcome),
        ]
        if let detail { obj["detail"] = .string(detail) }
        return .object(obj)
    }
}

/// 直近のツール操作履歴を軽量 JSONL 形式で記録・ローテーションする監査ログストア
public final class AuditLogStore: @unchecked Sendable {
    public static let shared = AuditLogStore()

    private let logFileURL: URL
    private let lockFileURL: URL
    private let maxEntries: Int

    public init(logFileURL: URL? = nil, maxEntries: Int = 500) {
        if let logFileURL {
            self.logFileURL = logFileURL
        } else {
            let cacheRoot = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
            self.logFileURL = cacheRoot.appendingPathComponent("audit_log.jsonl")
        }
        self.lockFileURL = self.logFileURL.appendingPathExtension("lock")
        self.maxEntries = max(1, maxEntries)
    }

    /// 監査ログを 1 件記録する（上限を超えた場合は古い行から原子トリムする）
    public func append(_ entry: AuditLogEntry) {
        let sanitized = AuditLogEntry(
            id: entry.id,
            timestamp: entry.timestamp,
            sessionID: ClientActivityRegistry.sanitize(entry.sessionID, maxLength: 64) ?? "-",
            transport: ClientActivityRegistry.sanitize(entry.transport, maxLength: 16) ?? "mcp",
            clientKey: ClientActivityRegistry.sanitize(entry.clientKey, maxLength: 80) ?? "unknown",
            clientName: ClientActivityRegistry.sanitize(entry.clientName, maxLength: 64) ?? "unknown",
            toolName: ClientActivityRegistry.sanitize(entry.toolName, maxLength: 80) ?? "(invalid)",
            durationMs: max(0, entry.durationMs),
            outcome: ClientActivityRegistry.sanitize(entry.outcome, maxLength: 24) ?? "error",
            detail: ClientActivityRegistry.sanitize(entry.detail, maxLength: 80)
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard var lineData = try? encoder.encode(sanitized) else { return }
        lineData.append(0x0A)

        ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            let dir = logFileURL.deletingLastPathComponent()
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

            if !FileManager.default.fileExists(atPath: logFileURL.path) {
                try? lineData.write(to: logFileURL, options: .atomic)
                Darwin.chmod(logFileURL.path, 0o600)
                return
            }

            if let handle = try? FileHandle(forWritingTo: logFileURL) {
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: lineData)
                try? handle.close()
                Darwin.chmod(logFileURL.path, 0o600)
            }

            // 上限を超過した場合は直近 maxEntries 件へ原子トリム
            if let content = try? Data(contentsOf: logFileURL),
               let text = String(data: content, encoding: .utf8)
            {
                let lines = text.split(separator: "\n", omittingEmptySubsequences: true)
                if lines.count > maxEntries {
                    let tail = lines.suffix(maxEntries).joined(separator: "\n") + "\n"
                    try? Data(tail.utf8).write(to: logFileURL, options: .atomic)
                    Darwin.chmod(logFileURL.path, 0o600)
                }
            }
        }
    }

    /// 直近の監査ログを新しい順に最大 `limit` 件返す
    public func recentEntries(limit: Int = 50) -> [AuditLogEntry] {
        guard limit > 0,
              let data = try? Data(contentsOf: logFileURL),
              let text = String(data: data, encoding: .utf8)
        else {
            return []
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true)
        var result: [AuditLogEntry] = []
        for rawLine in lines.reversed() {
            if let entry = try? decoder.decode(AuditLogEntry.self, from: Data(rawLine.utf8)) {
                result.append(entry)
                if result.count >= limit { break }
            }
        }
        return result
    }

    /// 監査ログを空にする
    public func clear() {
        ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            try? FileManager.default.removeItem(at: logFileURL)
        }
    }
}
