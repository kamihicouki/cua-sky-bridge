import Darwin
import Foundation
import Testing
@testable import CuaSkyBridgeCore

@Suite("LaunchAgentDiscovery 検出検証")
struct LaunchAgentDiscoveryTests {
    private func makeTempDir() throws -> URL {
        let raw = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-discovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
        if let resolved = realpath(raw.path, nil) {
            defer { free(resolved) }
            return URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
        }
        return raw
    }

    private func writePlist(_ dict: [String: Any], to url: URL) throws {
        let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        try data.write(to: url)
    }

    @Test("serve-http plist を検出し host と port を抽出できる")
    func discoversServeHTTPWithHostAndPort() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let plistURL = dir.appendingPathComponent("com.example.cua-sky-bridge.http.plist")
        try writePlist([
            "Label": "com.example.cua-sky-bridge.http",
            "ProgramArguments": [
                "/Applications/CuaSkyBridge.app/Contents/MacOS/cua-sky-bridge",
                "serve-http",
                "--host", "127.0.0.1",
                "--port", "9876",
                "--token-file", "/tmp/token",
            ],
        ], to: plistURL)

        let discovered = LaunchAgentDiscovery.discoverHTTPBridgeAgent(in: dir)
        #expect(discovered == DiscoveredHTTPBridgeAgent(
            label: "com.example.cua-sky-bridge.http",
            plistPath: plistURL.path,
            host: "127.0.0.1",
            port: 9876,
            usesMenubar: false
        ))
    }

    @Test("--menubar フラグと launchctl 稼働判定が正しく動作する")
    func detectsMenubarFlagAndRunningState() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let plistURL = dir.appendingPathComponent("com.example.cua-sky-bridge.menubar.plist")
        try writePlist([
            "Label": "com.example.cua-sky-bridge.menubar",
            "ProgramArguments": [
                "/Applications/CuaSkyBridge.app/Contents/MacOS/cua-sky-bridge",
                "serve-http",
                "--menubar",
            ],
        ], to: plistURL)

        let parsed = LaunchAgentDiscovery.parsePlist(at: plistURL)
        #expect(parsed?.usesMenubar == true)

        let runningSample = """
        gui/501/com.example.test = {
            active count = 1
            state = running
            pid = 12345
        }
        """
        let stoppedSample = """
        gui/501/com.example.test = {
            active count = 0
            state = not running
        }
        """
        #expect(LaunchAgentDiscovery.parseLaunchctlRunningState(runningSample) == true)
        #expect(LaunchAgentDiscovery.parseLaunchctlRunningState(stoppedSample) == false)
    }

    @Test("host と port 省略時は既定値 127.0.0.1:8766 にフォールバックする")
    func usesDefaultHostAndPortWhenOmitted() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let plistURL = dir.appendingPathComponent("com.example.cua-sky-bridge.default.plist")
        try writePlist([
            "Label": "com.example.cua-sky-bridge.default",
            "ProgramArguments": [
                "/usr/local/bin/cua-sky-bridge",
                "serve-http",
                "--token-file", "/tmp/token",
            ],
        ], to: plistURL)

        let parsed = LaunchAgentDiscovery.parsePlist(at: plistURL)
        #expect(parsed?.host == "127.0.0.1")
        #expect(parsed?.port == 8766)
    }

    @Test("Disabled=true や mcp/別バイナリ plist を除外する")
    func ignoresDisabledAndNonServeHTTPPlists() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Disabled = true
        try writePlist([
            "Label": "com.example.a.disabled",
            "Disabled": true,
            "ProgramArguments": [
                "/Applications/CuaSkyBridge.app/Contents/MacOS/cua-sky-bridge",
                "serve-http",
                "--port", "8766",
            ],
        ], to: dir.appendingPathComponent("a-disabled.plist"))

        // 2. mcp サブコマンド
        try writePlist([
            "Label": "com.example.b.mcp",
            "ProgramArguments": [
                "/usr/local/bin/cua-sky-bridge",
                "mcp",
            ],
        ], to: dir.appendingPathComponent("b-mcp.plist"))

        // 3. 別バイナリ
        try writePlist([
            "Label": "com.example.c.other",
            "ProgramArguments": [
                "/usr/bin/python3",
                "-m", "http.server",
                "serve-http",
            ],
        ], to: dir.appendingPathComponent("c-other.plist"))

        // 上記のみなら nil
        #expect(LaunchAgentDiscovery.discoverHTTPBridgeAgent(in: dir) == nil)

        // 有効なものを追加すればそれが選ばれる
        let validURL = dir.appendingPathComponent("d-valid.plist")
        try writePlist([
            "Label": "com.example.d.valid",
            "Disabled": false,
            "ProgramArguments": [
                "/Applications/CuaSkyBridge.app/Contents/MacOS/cua-sky-bridge",
                "serve-http",
                "--port", "8766",
            ],
        ], to: validURL)

        let discovered = LaunchAgentDiscovery.discoverHTTPBridgeAgent(in: dir)
        #expect(discovered?.label == "com.example.d.valid")
        #expect(discovered?.plistPath == validURL.path)

        // matchingPort / matchingLabel で一致しないものは除外し、一致するものを取得できる
        #expect(LaunchAgentDiscovery.discoverHTTPBridgeAgent(in: dir, matchingPort: 9999) == nil)
        #expect(LaunchAgentDiscovery.discoverHTTPBridgeAgent(in: dir, matchingLabel: "com.example.d.valid", matchingPort: 8766)?.label == "com.example.d.valid")
    }
}
