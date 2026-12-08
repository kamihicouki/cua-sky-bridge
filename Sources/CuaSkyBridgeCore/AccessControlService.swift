import CryptoKit
import Darwin
import Foundation
import Security

/// プロセス内 NSLock とプロセス間 `fcntl(F_SETLKW)` を組み合わせて安全にファイル操作を直列化する共通ヘルパー
enum ExclusiveFileLock {
    private final class LockRegistry: @unchecked Sendable {
        static let shared = LockRegistry()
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

    static func withLock<T>(lockFileURL: URL, _ body: () throws -> T) rethrows -> T {
        let resolvedPath = lockFileURL.standardizedFileURL.path
        let inProcessLock = LockRegistry.shared.lock(forPath: resolvedPath)
        inProcessLock.lock()
        defer { inProcessLock.unlock() }

        let dir = lockFileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = Darwin.open(lockFileURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else {
            return try body()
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

        return try body()
    }
}

/// アクセスポリシーの読み書きエラー
public enum AccessPolicyError: Error, CustomStringConvertible, Sendable {
    case readFailed(String)
    case writeFailed(String)

    public var description: String {
        switch self {
        case .readFailed(let msg), .writeFailed(let msg):
            return msg
        }
    }
}

/// 新規クライアント接続時のアクセス制御方針
public enum AccessMode: String, Codable, Sendable, CaseIterable {
    case allowByDefault = "allow_by_default"
    case approvalRequired = "approval_required"
}

/// ブリッジ全体のグローバル実行状態
public enum GlobalExecutionMode: String, Codable, Sendable, CaseIterable {
    case normal = "normal"
    case readOnly = "read_only"
    case paused = "paused"
}

/// クライアントごとの許可・制限・ブロック状態
public enum ClientDecision: String, Codable, Sendable, CaseIterable {
    case allow = "allow"
    case readOnly = "read_only"
    case deny = "deny"
    case pending = "pending"
}

/// クライアント単位の永続アクセスルール
public struct ClientAccessRule: Codable, Sendable, Equatable, Identifiable {
    public var id: String { clientKey }
    public let clientKey: String
    public let transport: String
    public let displayName: String
    public let remoteAddress: String?
    public let decision: ClientDecision
    public let updatedAt: Date
    public let note: String?

    public init(
        clientKey: String,
        transport: String,
        displayName: String,
        remoteAddress: String? = nil,
        decision: ClientDecision,
        updatedAt: Date = Date(),
        note: String? = nil
    ) {
        self.clientKey = clientKey
        self.transport = transport
        self.displayName = displayName
        self.remoteAddress = remoteAddress
        self.decision = decision
        self.updatedAt = updatedAt
        self.note = note
    }

    public func toJSON() -> JSONValue {
        let iso = ISO8601DateFormatter()
        var obj: [String: JSONValue] = [
            "client_key": .string(clientKey),
            "transport": .string(transport),
            "display_name": .string(displayName),
            "decision": .string(decision.rawValue),
            "updated_at": .string(iso.string(from: updatedAt)),
        ]
        if let remoteAddress { obj["remote_address"] = .string(remoteAddress) }
        if let note { obj["note"] = .string(note) }
        return .object(obj)
    }
}

/// 個別クライアント向けに発行された Bearer トークンの永続レコード（平文トークンは保存しない）
public struct ClientTokenRecord: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tokenID }
    public let tokenID: String
    public let label: String
    public let tokenHash: String
    public let createdAt: Date

    public var clientKey: String { "http-token:\(tokenID)" }

    public init(
        tokenID: String,
        label: String,
        tokenHash: String,
        createdAt: Date = Date()
    ) {
        self.tokenID = tokenID
        self.label = label
        self.tokenHash = tokenHash
        self.createdAt = createdAt
    }

    public func toJSON() -> JSONValue {
        let iso = ISO8601DateFormatter()
        return .object([
            "token_id": .string(tokenID),
            "label": .string(label),
            "client_key": .string(clientKey),
            "created_at": .string(iso.string(from: createdAt)),
        ])
    }
}

/// 認証済み HTTP クライアントの検証可能プリンシパル
public struct AuthenticatedHTTPClient: Sendable, Equatable {
    public let clientKey: String
    public let defaultDisplayName: String
    public let isSharedToken: Bool
    public let tokenID: String?

    public init(
        clientKey: String,
        defaultDisplayName: String,
        isSharedToken: Bool,
        tokenID: String?
    ) {
        self.clientKey = clientKey
        self.defaultDisplayName = defaultDisplayName
        self.isSharedToken = isSharedToken
        self.tokenID = tokenID
    }
}

/// 永続化されるアクセス制御ポリシー全体
public struct AccessPolicyState: Codable, Sendable, Equatable {
    public var accessMode: AccessMode
    public var globalExecutionMode: GlobalExecutionMode
    public var rules: [String: ClientAccessRule]
    public var disconnectedSessionIDs: [String: Date]
    public var clientTokens: [ClientTokenRecord]

    enum CodingKeys: String, CodingKey {
        case accessMode
        case globalExecutionMode
        case rules
        case disconnectedSessionIDs
        case clientTokens
    }

    public init(
        accessMode: AccessMode = .allowByDefault,
        globalExecutionMode: GlobalExecutionMode = .normal,
        rules: [String: ClientAccessRule] = [:],
        disconnectedSessionIDs: [String: Date] = [:],
        clientTokens: [ClientTokenRecord] = []
    ) {
        self.accessMode = accessMode
        self.globalExecutionMode = globalExecutionMode
        self.rules = rules
        self.disconnectedSessionIDs = disconnectedSessionIDs
        self.clientTokens = clientTokens
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.accessMode = try container.decode(AccessMode.self, forKey: .accessMode)
        self.globalExecutionMode = try container.decode(GlobalExecutionMode.self, forKey: .globalExecutionMode)
        self.rules = try container.decode([String: ClientAccessRule].self, forKey: .rules)
        self.disconnectedSessionIDs = try container.decode([String: Date].self, forKey: .disconnectedSessionIDs)
        self.clientTokens = try container.decodeIfPresent([ClientTokenRecord].self, forKey: .clientTokens) ?? []
    }

    public var pendingRules: [ClientAccessRule] {
        rules.values
            .filter { $0.decision == .pending }
            .sorted { $0.updatedAt > $1.updatedAt }
    }

    public var blockedRules: [ClientAccessRule] {
        rules.values
            .filter { $0.decision == .deny }
            .sorted { $0.updatedAt > $1.updatedAt }
    }

    public var sortedRules: [ClientAccessRule] {
        rules.values.sorted { lhs, rhs in
            if lhs.decision != rhs.decision {
                return Self.rank(lhs.decision) < Self.rank(rhs.decision)
            }
            if lhs.updatedAt != rhs.updatedAt {
                return lhs.updatedAt > rhs.updatedAt
            }
            return lhs.clientKey < rhs.clientKey
        }
    }

    private static func rank(_ decision: ClientDecision) -> Int {
        switch decision {
        case .pending: return 0
        case .deny: return 1
        case .readOnly: return 2
        case .allow: return 3
        }
    }

    public func toJSON() -> JSONValue {
        .object([
            "access_mode": .string(accessMode.rawValue),
            "global_execution_mode": .string(globalExecutionMode.rawValue),
            "rules": .array(sortedRules.map { $0.toJSON() }),
            "client_tokens": .array(clientTokens.map { $0.toJSON() }),
        ])
    }
}

/// 接続またはツール呼び出し時の認可判定結果
public enum ConnectionCheckResult: Sendable, Equatable {
    case allowed(readOnly: Bool)
    case denied(code: String, message: String)
}

/// ローカル処理や AX 操作を途中で緊急停止・切断・ブロックするための中断理由
public struct BridgeExecutionAbort: Sendable, Equatable {
    public let code: String
    public let message: String
    public let extraFields: [String: JSONValue]

    public init(
        code: String,
        message: String,
        extraFields: [String: JSONValue] = [:]
    ) {
        self.code = code
        self.message = message
        self.extraFields = extraFields
    }

    public static let paused = BridgeExecutionAbort(
        code: "bridge_paused",
        message: "CuaSkyBridge が緊急一時停止（Pause）に切り替えられたため処理を中断しました。",
        extraFields: ["stop_confirmed": .bool(true)]
    )

    public static func pausedUnconfirmed(detail: String) -> BridgeExecutionAbort {
        BridgeExecutionAbort(
            code: "bridge_paused_unconfirmed",
            message: "緊急停止を指示しましたが外部 CuaDriver デーモンの停止を確認できませんでした（実行中の操作が継続している可能性があります）: \(detail)",
            extraFields: [
                "stop_confirmed": .bool(false),
                "detail": .string(detail),
            ]
        )
    }

    public func toToolResult() -> JSONValue {
        var obj = extraFields
        obj["code"] = .string(code)
        return JSONRPC.toolResult(
            text: message,
            structuredContent: .object(obj),
            isError: true
        )
    }
}

/// クライアント別アクセス許可・ブロック・一時停止・読み取り専用モードを管理するサービス
public final class AccessControlService: @unchecked Sendable {
    public static let shared = AccessControlService()

    private enum PolicyLoadResult {
        case missing
        case loaded(AccessPolicyState)
        case failed(String)
    }

    private let policyFileURL: URL
    private let lockFileURL: URL
    private let cacheLock = NSLock()
    private var lastKnownGoodState: AccessPolicyState?

    private static let genericClientNames: Set<String> = [
        "http-client", "stdio-client", "unknown", ""
    ]

    /// 読み取り専用モードで許可されるツール名の厳格ホワイトリスト（ファイル保存など副作用を伴う引数は拒否）
    private static let alwaysReadOnlyTools: Set<String> = [
        "cua/driver/v1/exchange:metadata",
        "cua/driver/v1/exchange:list",
        "cua_sky_topology",
        "cua_sky_capture_display",
        "list_apps",
        "list_windows",
        "get_window_state",
        "verify_state",
        "get_screen_size",
        "get_desktop_state",
        "get_cursor_position",
        "get_agent_cursor_state",
        "health_report",
        "get_config",
        "get_accessibility_tree",
        "get_browser_state",
        "get_recording_state",
        "get_session",
        "list_sessions",
        "get_guide",
        "check_for_update",
        "parse_visual_regions",
    ]

    public init(policyFileURL: URL? = nil) {
        if let policyFileURL {
            self.policyFileURL = policyFileURL
        } else {
            let configDir = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".config/cua-sky-bridge", isDirectory: true)
            self.policyFileURL = configDir.appendingPathComponent("access_policy.json")
        }
        self.lockFileURL = self.policyFileURL.appendingPathExtension("lock")
    }

    public static let sharedHTTPTokenClientKey = "http:shared-token"

    /// 汎用クライアント名（自動推論前の仮名）かどうかを判定する
    public static func isGenericClientName(_ raw: String?) -> Bool {
        guard let clean = ClientActivityRegistry.sanitize(raw)?.lowercased() else {
            return true
        }
        return genericClientNames.contains(clean)
    }

    /// OS から検証可能な stdio 親プロセス識別キーを生成する（自己申告名では生成しない）
    public static func makeVerifiedStdioClientKey(
        parentProcessName: String?,
        parentPID: Int32
    ) -> String {
        if !isGenericClientName(parentProcessName),
           let segment = sanitizeKeySegment(parentProcessName)
        {
            return "stdio:\(segment)"
        }
        return "stdio:pid-\(parentPID)"
    }

    /// 指定ツールが副作用のない読み取り専用操作かを判定する
    public static func isReadOnlyTool(name: String, arguments: JSONValue) -> Bool {
        // 任意パスへのファイル保存を指定するツール呼び出しは読み取り専用では常に禁止する（空白のみの非空文字列も実行側と揃えて拒否）
        for key in [
            "out_file",
            "output_path",
            "save_path",
            "screenshot_out_file",
            "debug_image_out",
            "output_dir",
        ] {
            if let val = arguments[key], val != .null {
                if let str = val.stringValue {
                    if !str.isEmpty {
                        return false
                    }
                } else {
                    return false
                }
            }
        }

        if alwaysReadOnlyTools.contains(name) {
            return true
        }
        switch name {
        case "cua_sky_offspace_ax":
            return arguments["action"]?.stringValue == "inspect"
        case "cua_sky_workspace":
            return arguments["action"]?.stringValue == "status"
        case "agent_display":
            return arguments["action"]?.stringValue == "list"
        case "check_permissions":
            // prompt: true（や不明な非false値）は権限要求ダイアログを表示し画面干渉するため拒否
            guard let promptVal = arguments["prompt"], promptVal != .null else {
                return true
            }
            return promptVal.boolValue == false
        default:
            return false
        }
    }

    /// HTTP Bearer トークンを検証し、改ざん不能な検証済みプリンシパルを返す
    public func authenticateBearerToken(
        _ presentedToken: String,
        sharedBearerToken: String
    ) -> AuthenticatedHTTPClient? {
        guard !presentedToken.isEmpty else {
            return nil
        }
        if !sharedBearerToken.isEmpty,
           BearerAuth.constantTimeEquals(presentedToken, sharedBearerToken)
        {
            return AuthenticatedHTTPClient(
                clientKey: Self.sharedHTTPTokenClientKey,
                defaultDisplayName: "shared-token",
                isSharedToken: true,
                tokenID: nil
            )
        }
        guard case .loaded(let state) = loadEffectiveState() else {
            return nil
        }
        let presentedHash = Self.sha256Hex(presentedToken)
        for rec in state.clientTokens where BearerAuth.constantTimeEquals(presentedHash, rec.tokenHash) {
            return AuthenticatedHTTPClient(
                clientKey: rec.clientKey,
                defaultDisplayName: rec.label,
                isSharedToken: false,
                tokenID: rec.tokenID
            )
        }
        return nil
    }

    /// 指定トークン ID が失効せず有効かどうかを判定する（ポリシー破損時は fail-closed）
    public func isTokenActive(_ tokenID: String) -> Bool {
        guard case .loaded(let state) = loadEffectiveState() else {
            return false
        }
        return state.clientTokens.contains { $0.tokenID == tokenID }
    }

    /// 個別クライアント専用の暗号ランダム Bearer トークンを発行し、ハッシュと初期ルールを保存する
    public func issueClientToken(
        label: String,
        decision: ClientDecision = .allow,
        now: Date = Date()
    ) throws -> (token: String, record: ClientTokenRecord, state: AccessPolicyState) {
        let secretHex = try Self.randomHex(byteCount: 32)
        let plainToken = "cua_sky_\(secretHex)"
        let cleanLabel = ClientActivityRegistry.sanitize(label, maxLength: 40) ?? "client"
        let prefix = String((Self.sanitizeKeySegment(cleanLabel) ?? "client").prefix(24))

        return try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            var candidateID = ""
            for _ in 0..<8 {
                let suffix = try Self.randomHex(byteCount: 4)
                let proposed = "\(prefix)-\(suffix)"
                if !state.clientTokens.contains(where: { $0.tokenID == proposed }) {
                    candidateID = proposed
                    break
                }
            }
            if candidateID.isEmpty {
                throw AccessPolicyError.writeFailed("一意なトークン ID の生成に失敗しました。")
            }

            let record = ClientTokenRecord(
                tokenID: candidateID,
                label: cleanLabel,
                tokenHash: Self.sha256Hex(plainToken),
                createdAt: now
            )
            state.clientTokens.append(record)
            state.rules[record.clientKey] = ClientAccessRule(
                clientKey: record.clientKey,
                transport: "http",
                displayName: cleanLabel,
                remoteAddress: nil,
                decision: decision,
                updatedAt: now,
                note: "個別トークン発行"
            )
            try writeStateLocked(state)
            return (plainToken, record, state)
        }
    }

    /// 指定トークン ID を失効させ、対応するルールも削除する
    @discardableResult
    public func revokeClientToken(tokenID: String, now: Date = Date()) throws -> AccessPolicyState {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            let targetKey = "http-token:\(tokenID)"
            let removedTokenCount = state.clientTokens.count
            state.clientTokens.removeAll { $0.tokenID == tokenID }
            let removedRule = state.rules.removeValue(forKey: targetKey) != nil
            if state.clientTokens.count != removedTokenCount || removedRule {
                try writeStateLocked(state)
            }
            return state
        }
    }

    /// 現在のポリシー状態をスナップショットとして取得する（既存ファイル破損時は安全側の制限状態を返す）
    public func currentState() -> AccessPolicyState {
        switch loadEffectiveState() {
        case .missing:
            return cacheLock.withLock { lastKnownGoodState } ?? AccessPolicyState()
        case .loaded(let state):
            return state
        case .failed:
            return cacheLock.withLock { lastKnownGoodState }
                ?? AccessPolicyState(accessMode: .approvalRequired, globalExecutionMode: .paused)
        }
    }

    /// クライアント接続（initialize / 新規セッション）の許可判定を行う
    public func evaluateConnection(
        clientKey: String,
        transport: String,
        displayName: String,
        remoteAddress: String?,
        now: Date = Date()
    ) -> ConnectionCheckResult {
        switch loadEffectiveState() {
        case .failed(let reason):
            if let fallback = cacheLock.withLock({ lastKnownGoodState }) {
                return evaluateAgainstState(fallback, clientKey: clientKey)
            }
            return .denied(
                code: "policy_corrupted",
                message: "アクセスポリシーの読み込みに失敗したため安全側で接続を拒否しました（\(reason)）。"
            )

        case .missing:
            if let fallback = cacheLock.withLock({ lastKnownGoodState }) {
                return evaluateAgainstState(fallback, clientKey: clientKey)
            }
            return .allowed(readOnly: false)

        case .loaded(let state):
            if let result = evaluateAgainstLoadedStateOrNilIfNeedsPendingWrite(state, clientKey: clientKey) {
                return result
            }
        }

        // approvalRequired かつ未登録クライアント -> 排他ロック下で pending として永続化
        return (try? ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            let state = try readStateStrictLocked(now: now)
            if let existing = state.rules[clientKey] {
                return evaluateRuleDecision(existing.decision, clientKey: clientKey)
            }
            if state.accessMode == .allowByDefault {
                return .allowed(readOnly: false)
            }

            var updated = state
            updated.rules[clientKey] = ClientAccessRule(
                clientKey: clientKey,
                transport: transport,
                displayName: ClientActivityRegistry.sanitize(displayName) ?? clientKey,
                remoteAddress: ClientActivityRegistry.sanitize(remoteAddress, maxLength: 64),
                decision: .pending,
                updatedAt: now,
                note: "初回接続待ち"
            )
            try writeStateLocked(updated)
            return .denied(
                code: "client_approval_required",
                message: "クライアント（\(clientKey)）は承認待ちです。CuaSkyBridge のメニューまたは状態画面から許可してください。"
            )
        }) ?? .denied(
            code: "policy_persist_failed",
            message: "アクセスポリシーの保存または読み込みに失敗したため安全側で接続を拒否しました。"
        )
    }

    /// ツール実行（tools/call）前のアクセス・停止・読み取り専用チェックを行う
    public func evaluateToolCall(
        sessionID: String?,
        clientKey: String,
        toolName: String,
        arguments: JSONValue
    ) -> ConnectionCheckResult {
        let state: AccessPolicyState
        switch loadEffectiveState() {
        case .failed(let reason):
            if let fallback = cacheLock.withLock({ lastKnownGoodState }) {
                state = fallback
            } else {
                return .denied(
                    code: "policy_corrupted",
                    message: "アクセスポリシーが破損しているため操作を停止しています（\(reason)）。"
                )
            }
        case .missing:
            state = cacheLock.withLock { lastKnownGoodState } ?? AccessPolicyState()
        case .loaded(let loaded):
            state = loaded
        }

        if let sessionID, state.disconnectedSessionIDs[sessionID] != nil {
            return .denied(
                code: "session_disconnected",
                message: "このセッション（\(sessionID)）は管理者により切断されました。再接続してください。"
            )
        }

        if state.globalExecutionMode == .paused {
            return .denied(
                code: "bridge_paused",
                message: "CuaSkyBridge は現在緊急一時停止（Pause）中です。メニューバーから再開してください。"
            )
        }

        if let rule = state.rules[clientKey] {
            switch rule.decision {
            case .deny:
                return .denied(
                    code: "client_blocked",
                    message: "このクライアント（\(clientKey)）はブロックされています。"
                )
            case .pending:
                return .denied(
                    code: "client_approval_required",
                    message: "このクライアント（\(clientKey)）は承認待ちです。"
                )
            case .allow, .readOnly:
                break
            }
        } else if state.accessMode == .approvalRequired {
            return .denied(
                code: "client_approval_required",
                message: "このクライアント（\(clientKey)）は未承認です。CuaSkyBridge から許可してください。"
            )
        }

        let clientReadOnly = (state.rules[clientKey]?.decision == .readOnly)
        let isReadOnly = (state.globalExecutionMode == .readOnly) || clientReadOnly
        if isReadOnly && !Self.isReadOnlyTool(name: toolName, arguments: arguments) {
            return .denied(
                code: "bridge_read_only_mode",
                message: "読み取り専用モード中のため、操作系ツール '\(toolName)' は拒否されました。"
            )
        }

        return .allowed(readOnly: isReadOnly)
    }

    /// 新規接続モードを切り替える（承認制への切替時は接続中クライアントを自動許可して既存セッションを守る）
    @discardableResult
    public func setAccessMode(
        _ mode: AccessMode,
        autoAllowClients: [ClientConnectionInfo] = [],
        now: Date = Date()
    ) throws -> AccessPolicyState {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            state.accessMode = mode
            if mode == .approvalRequired {
                for client in autoAllowClients where state.rules[client.clientKey] == nil {
                    state.rules[client.clientKey] = ClientAccessRule(
                        clientKey: client.clientKey,
                        transport: client.transport,
                        displayName: client.clientName,
                        remoteAddress: client.remoteAddress,
                        decision: .allow,
                        updatedAt: now,
                        note: "承認制切替時に自動許可"
                    )
                }
            }
            try writeStateLocked(state)
            return state
        }
    }

    /// グローバル実行モード（通常 / 読み取り専用 / 一時停止）を設定する
    @discardableResult
    public func setGlobalExecutionMode(_ mode: GlobalExecutionMode, now: Date = Date()) throws -> AccessPolicyState {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            state.globalExecutionMode = mode
            try writeStateLocked(state)
            return state
        }
    }

    /// クライアント別ルールを作成または更新する
    @discardableResult
    public func setClientRule(
        clientKey: String,
        transport: String,
        displayName: String,
        remoteAddress: String? = nil,
        decision: ClientDecision,
        note: String? = nil,
        now: Date = Date()
    ) throws -> AccessPolicyState {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            let existing = state.rules[clientKey]
            state.rules[clientKey] = ClientAccessRule(
                clientKey: clientKey,
                transport: ClientActivityRegistry.sanitize(transport, maxLength: 16) ?? existing?.transport ?? "mcp",
                displayName: ClientActivityRegistry.sanitize(displayName) ?? existing?.displayName ?? clientKey,
                remoteAddress: ClientActivityRegistry.sanitize(remoteAddress, maxLength: 64) ?? existing?.remoteAddress,
                decision: decision,
                updatedAt: now,
                note: ClientActivityRegistry.sanitize(note, maxLength: 80)
            )
            try writeStateLocked(state)
            return state
        }
    }

    /// クライアント別ルールを削除する
    @discardableResult
    public func removeClientRule(clientKey: String, now: Date = Date()) throws -> AccessPolicyState {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            if state.rules.removeValue(forKey: clientKey) != nil {
                try writeStateLocked(state)
            }
            return state
        }
    }

    /// 指定セッションの強制切断を要求する
    public func requestSessionDisconnect(sessionID: String, now: Date = Date()) throws {
        try ExclusiveFileLock.withLock(lockFileURL: lockFileURL) {
            var state = try readStateStrictLocked(now: now)
            state.disconnectedSessionIDs[sessionID] = now
            try writeStateLocked(state)
        }
    }

    /// 指定セッションに切断要求が出されているかを返す
    public func isSessionDisconnected(_ sessionID: String) -> Bool {
        currentState().disconnectedSessionIDs[sessionID] != nil
    }

    // MARK: - Private Helpers

    private func evaluateAgainstState(_ state: AccessPolicyState, clientKey: String) -> ConnectionCheckResult {
        if let rule = state.rules[clientKey] {
            return evaluateRuleDecision(rule.decision, clientKey: clientKey)
        }
        if state.accessMode == .allowByDefault {
            return .allowed(readOnly: false)
        }
        return .denied(
            code: "client_approval_required",
            message: "クライアント（\(clientKey)）は未承認です。CuaSkyBridge から許可してください。"
        )
    }

    private func evaluateAgainstLoadedStateOrNilIfNeedsPendingWrite(
        _ state: AccessPolicyState,
        clientKey: String
    ) -> ConnectionCheckResult? {
        if let rule = state.rules[clientKey] {
            return evaluateRuleDecision(rule.decision, clientKey: clientKey)
        }
        if state.accessMode == .allowByDefault {
            return .allowed(readOnly: false)
        }
        return nil
    }

    private func evaluateRuleDecision(_ decision: ClientDecision, clientKey: String) -> ConnectionCheckResult {
        switch decision {
        case .allow:
            return .allowed(readOnly: false)
        case .readOnly:
            return .allowed(readOnly: true)
        case .deny:
            return .denied(
                code: "client_blocked",
                message: "このクライアント（\(clientKey)）は CuaSkyBridge でブロックされています。"
            )
        case .pending:
            return .denied(
                code: "client_approval_required",
                message: "クライアント（\(clientKey)）は承認待ちです。CuaSkyBridge のメニューまたは状態画面から許可してください。"
            )
        }
    }

    private static func sha256Hex(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }

    private static func randomHex(byteCount: Int) throws -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let rc = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard rc == errSecSuccess else {
            throw AccessPolicyError.writeFailed("暗号乱数の生成に失敗しました (OSStatus=\(rc))。")
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func sanitizeKeySegment(_ raw: String?) -> String? {
        guard let clean = ClientActivityRegistry.sanitize(raw, maxLength: 64)?.lowercased(),
              !clean.isEmpty
        else {
            return nil
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789._:-")
        let mapped = String(clean.unicodeScalars.map { scalar in
            allowed.contains(scalar) ? Character(scalar) : "_"
        })
        return mapped.isEmpty ? nil : mapped
    }

    private func loadEffectiveState() -> PolicyLoadResult {
        var st = stat()
        if lstat(policyFileURL.path, &st) != 0 {
            if errno == ENOENT {
                return .missing
            }
            return .failed("stat failed errno=\(errno)")
        }

        do {
            let data = try Data(contentsOf: policyFileURL)
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            let decoded = try decoder.decode(AccessPolicyState.self, from: data)
            cacheLock.withLock {
                lastKnownGoodState = decoded
            }
            return .loaded(decoded)
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    private func readStateStrictLocked(now: Date) throws -> AccessPolicyState {
        var state: AccessPolicyState
        switch loadEffectiveState() {
        case .missing:
            state = cacheLock.withLock { lastKnownGoodState } ?? AccessPolicyState()
        case .loaded(let loaded):
            state = loaded
        case .failed(let reason):
            throw AccessPolicyError.readFailed("アクセスポリシーファイルを読めません: \(reason)")
        }
        // 1時間以上経過した切断記録を自動掃除する
        let cutoff = now.addingTimeInterval(-3600)
        state.disconnectedSessionIDs = state.disconnectedSessionIDs.filter { $0.value >= cutoff }
        return state
    }

    private func writeStateLocked(_ state: AccessPolicyState) throws {
        do {
            let dir = policyFileURL.deletingLastPathComponent()
            if !FileManager.default.fileExists(atPath: dir.path) {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                _ = Darwin.chmod(dir.path, 0o700)
            }
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(state)
            try data.write(to: policyFileURL, options: .atomic)
            if Darwin.chmod(policyFileURL.path, 0o600) != 0 {
                let err = errno
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
            }
            cacheLock.withLock {
                lastKnownGoodState = state
            }
        } catch {
            throw AccessPolicyError.writeFailed("アクセスポリシーを保存できません: \(error.localizedDescription)")
        }
    }
}
