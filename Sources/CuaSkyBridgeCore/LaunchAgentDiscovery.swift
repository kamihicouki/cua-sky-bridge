import Darwin
import Foundation

/// 検出された HTTP ブリッジ用 LaunchAgent の情報
public struct DiscoveredHTTPBridgeAgent: Sendable, Equatable {
    public let label: String
    public let plistPath: String
    public let host: String
    public let port: UInt16
    public let usesMenubar: Bool

    public init(
        label: String,
        plistPath: String,
        host: String,
        port: UInt16,
        usesMenubar: Bool = false
    ) {
        self.label = label
        self.plistPath = plistPath
        self.host = host
        self.port = port
        self.usesMenubar = usesMenubar
    }
}

/// `~/Library/LaunchAgents` から CuaSkyBridge HTTP ブリッジ設定を検出・起動するヘルパー
public enum LaunchAgentDiscovery {
    /// 既定のユーザー LaunchAgents ディレクトリを返す
    public static func defaultLaunchAgentsDirectory() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
    }

    /// 指定ディレクトリ内の `*.plist` をファイル名昇順で走査し、条件に一致する最初の有効な HTTP ブリッジ設定を返す
    public static func discoverHTTPBridgeAgent(
        in directory: URL = defaultLaunchAgentsDirectory(),
        matchingLabel: String? = nil,
        matchingPort: UInt16? = nil
    ) -> DiscoveredHTTPBridgeAgent? {
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }

        let plists = entries
            .filter { $0.pathExtension == "plist" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        for url in plists {
            guard let agent = parsePlist(at: url) else { continue }
            if let matchingLabel, !matchingLabel.isEmpty, agent.label != matchingLabel {
                continue
            }
            if let matchingPort, agent.port != matchingPort {
                continue
            }
            return agent
        }
        return nil
    }

    /// LaunchAgent plist を解析し、`cua-sky-bridge serve-http` 設定であれば構造化して返す
    public static func parsePlist(at url: URL) -> DiscoveredHTTPBridgeAgent? {
        guard let data = try? Data(contentsOf: url),
              let raw = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = raw as? [String: Any]
        else {
            return nil
        }

        if let disabled = dict["Disabled"] as? Bool, disabled {
            return nil
        }

        guard let label = dict["Label"] as? String, !label.isEmpty,
              let programArgs = dict["ProgramArguments"] as? [String],
              let executable = programArgs.first,
              URL(fileURLWithPath: executable).lastPathComponent == "cua-sky-bridge"
        else {
            return nil
        }

        let subArgs = Array(programArgs.dropFirst())
        guard subArgs.contains("serve-http") else {
            return nil
        }

        let host = parseOption("--host", in: subArgs) ?? "127.0.0.1"
        let port = parseOption("--port", in: subArgs).flatMap { UInt16($0) } ?? 8766
        let usesMenubar = subArgs.contains("--menubar")

        return DiscoveredHTTPBridgeAgent(
            label: label,
            plistPath: url.path,
            host: host,
            port: port,
            usesMenubar: usesMenubar
        )
    }

    /// 指定された LaunchAgent がすでに稼働中 (`state = running`) かどうかを返す
    public static func isAgentRunning(label: String) -> Bool {
        let uid = getuid()
        let result = runLaunchctl(["print", "gui/\(uid)/\(label)"])
        guard result.status == 0 else { return false }
        return parseLaunchctlRunningState(result.stdout)
    }

    /// 指定された LaunchAgent が launchd に登録済み（稼働・待機問わず）かを返す
    public static func isAgentLoaded(label: String) -> Bool {
        let uid = getuid()
        return runLaunchctl(["print", "gui/\(uid)/\(label)"]).status == 0
    }

    /// `launchctl print` の出力文字列から稼働中 (`state = running`) かどうかを判定する
    public static func parseLaunchctlRunningState(_ output: String) -> Bool {
        output
            .split(whereSeparator: \.isNewline)
            .contains { line in
                line.trimmingCharacters(in: .whitespacesAndNewlines) == "state = running"
            }
    }

    /// LaunchAgent が停止中・未登録の場合のみ非破壊で起動する（稼働中の既存セッションは再起動しない）
    @discardableResult
    public static func bootstrapOrKickstart(agent: DiscoveredHTTPBridgeAgent) -> Bool {
        if isAgentRunning(label: agent.label) {
            return true
        }

        let uid = getuid()
        if !isAgentLoaded(label: agent.label) {
            let boot = runLaunchctl(["bootstrap", "gui/\(uid)", agent.plistPath])
            if boot.status != 0 && !isAgentLoaded(label: agent.label) {
                return false
            }
        }

        if isAgentRunning(label: agent.label) {
            return true
        }

        // RunAtLoad=false 等の plist では bootstrap だけでは起動しないため -k 無しで起動要求する
        return runLaunchctl(["kickstart", "gui/\(uid)/\(agent.label)"]).status == 0
    }

    private static func parseOption(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
            return nil
        }
        return args[idx + 1]
    }

    private static func runLaunchctl(_ arguments: [String]) -> (status: Int32, stdout: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        proc.arguments = arguments
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            let stdout = String(data: data, encoding: .utf8) ?? ""
            return (proc.terminationStatus, stdout)
        } catch {
            return (-1, "")
        }
    }
}
