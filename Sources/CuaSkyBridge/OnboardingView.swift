import AppKit
import ApplicationServices
import CoreGraphics
import CuaSkyBridgeCore
import Foundation
import SwiftUI

/// 初期設定・権限ガイダンス画面の状態管理モデル
@MainActor
final class OnboardingViewModel: ObservableObject {
    @Published var snapshot: BridgeStatusSnapshot
    @Published var launchAgentRunning: Bool
    @Published var copiedMessage: String?
    @Published var actionMessage: String?
    @Published var isRestarting = false

    let cuaBin: String
    let httpHost: String
    let httpPort: UInt16
    let inProcessHTTPServer: Bool
    let launchAgentLabel: String?
    let launchAgentPlistPath: String?
    let onStartLaunchAgent: (() -> Void)?

    var hasConfiguredLaunchAgent: Bool {
        (launchAgentLabel?.isEmpty == false) && (launchAgentPlistPath?.isEmpty == false)
    }

    private var cachedCuaVersion: String?
    private var cachedExistingProfileGranted: Bool?
    private var pollCycleCount = 0
    private var pollTask: Task<Void, Never>?

    init(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        inProcessHTTPServer: Bool = false,
        launchAgentLabel: String? = nil,
        launchAgentPlistPath: String? = nil,
        onStartLaunchAgent: (() -> Void)? = nil
    ) {
        self.cuaBin = cuaBin
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.inProcessHTTPServer = inProcessHTTPServer
        self.launchAgentLabel = launchAgentLabel
        self.launchAgentPlistPath = launchAgentPlistPath
        self.onStartLaunchAgent = onStartLaunchAgent
        self.launchAgentRunning = inProcessHTTPServer
        self.snapshot = BridgeStatusSnapshot(
            bridgeVersion: BridgeMultiplexer.bridgeVersion,
            cuaBin: cuaBin,
            cuaExecutable: FileManager.default.isExecutableFile(atPath: cuaBin),
            cuaVersion: "確認中...",
            bridgeAXTrusted: AXIsProcessTrusted(),
            bridgeScreenRecording: CGPreflightScreenCaptureAccess(),
            remoteTokenSupported: SkyLightBridge.shared.supportsRemoteToken,
            spaceEnumSupported: SkyLightBridge.shared.supportsSpaceEnumeration,
            activeSpaceID: SkyLightBridge.shared.activeSpaceID(),
            displays: TopologyService.collectDisplays(),
            httpHost: httpHost,
            httpPort: httpPort,
            httpHealthy: inProcessHTTPServer
        )
    }

    func startPolling() {
        stopPolling()
        pollTask = Task { [weak self] in
            await self?.refresh(forceReloadVersion: true)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                if Task.isCancelled { break }
                await self?.refresh(forceReloadVersion: false)
            }
        }
    }

    func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    func refresh(forceReloadVersion: Bool = false) async {
        pollCycleCount += 1
        let refreshGrant = forceReloadVersion || cachedExistingProfileGranted == nil || (pollCycleCount % 5 == 0)
        let latest = await BridgeDiagnostics.collect(
            cuaBin: cuaBin,
            httpHost: httpHost,
            httpPort: httpPort,
            inProcessHTTPHealthy: inProcessHTTPServer ? true : nil,
            cachedCuaVersion: forceReloadVersion ? nil : cachedCuaVersion,
            cachedExistingProfileGranted: refreshGrant ? nil : cachedExistingProfileGranted
        )
        if latest.cuaVersion != "unknown" && latest.cuaVersion != "not installed" {
            cachedCuaVersion = latest.cuaVersion
        }
        cachedExistingProfileGranted = latest.cuaExistingProfileGranted
        let running: Bool
        if inProcessHTTPServer {
            running = true
        } else if let label = launchAgentLabel, !label.isEmpty {
            running = await Task.detached(priority: .utility) {
                LaunchAgentDiscovery.isAgentRunning(label: label)
            }.value
        } else {
            running = false
        }
        snapshot = latest
        launchAgentRunning = running
    }

    func requestAccessibilityPermission() {
        // Swift 6 の共有グローバル参照警告を避けるため文字列キーリテラルでプロンプト指定を行う
        let options = [("AXTrustedCheckOptionPrompt" as CFString): kCFBooleanTrue!] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
        openSystemSettings(anchor: "Privacy_Accessibility")
        actionMessage = "アクセシビリティ設定を開きました。CuaSkyBridge を ON にすると数秒で自動反映されます。"
    }

    func requestScreenRecordingPermission() {
        _ = CGRequestScreenCaptureAccess()
        openSystemSettings(anchor: "Privacy_ScreenCapture")
        actionMessage = "画面収録設定を開きました。CuaSkyBridge を ON にしたあと、反映に再起動が必要な場合があります。"
    }

    func openSystemSettings(anchor: String) {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?\(anchor)") {
            NSWorkspace.shared.open(url)
        }
    }

    func revealAppInFinder() {
        let bundleURL = Bundle.main.bundleURL
        NSWorkspace.shared.activateFileViewerSelecting([bundleURL])
    }

    func copyMCPConfigSnippet() {
        let cliPath = resolvePreferredCLIPath()
        let snippet = """
        {
          "mcpServers": {
            "cua-driver": {
              "command": "\(cliPath)",
              "args": ["mcp"],
              "disabled": false
            }
          }
        }
        """
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(snippet, forType: .string)
        showCopiedBanner("Antigravity / MCP 用設定 JSON をコピーしました")
    }

    func copyCuaInstallCommand() {
        let cmd = "/bin/bash -c \"$(curl -fsSL https://cua.ai/driver/install.sh)\""
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        showCopiedBanner("cua-driver インストールコマンドをコピーしました")
    }

    func startLaunchAgent() {
        onStartLaunchAgent?()
    }

    func restartLaunchAgent() {
        guard let label = launchAgentLabel, !label.isEmpty else { return }
        isRestarting = true
        actionMessage = "ブリッジを再起動しています..."
        let uid = getuid()
        let reloadInUI = !inProcessHTTPServer
        Task.detached { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            proc.arguments = ["kickstart", "-k", "gui/\(uid)/\(label)"]
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            let didRun: Bool
            do {
                try proc.run()
                proc.waitUntilExit()
                didRun = (proc.terminationStatus == 0)
            } catch {
                didRun = false
            }

            if !didRun {
                if reloadInUI {
                    await self?.refresh(forceReloadVersion: false)
                }
                await MainActor.run { [weak self] in
                    self?.isRestarting = false
                    self?.actionMessage = "ブリッジの再起動に失敗しました（LaunchAgent が未登録または無効です）。"
                }
                return
            }

            if reloadInUI {
                try? await Task.sleep(for: .milliseconds(400))
                await self?.refresh(forceReloadVersion: false)
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isRestarting = false
                    if self.launchAgentRunning || self.snapshot.httpHealthy {
                        self.actionMessage = "ブリッジを再起動しました。"
                    } else {
                        self.actionMessage = "再起動要求は完了しましたが、稼働状態を確認できませんでした。"
                    }
                }
            }
        }
    }

    private func resolvePreferredCLIPath() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let localCLI = "\(home)/.local/bin/cua-sky-bridge"
        if FileManager.default.isExecutableFile(atPath: localCLI) {
            return localCLI
        }
        return Bundle.main.executablePath ?? "cua-sky-bridge"
    }

    private func showCopiedBanner(_ message: String) {
        copiedMessage = message
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(3))
            if self?.copiedMessage == message {
                self?.copiedMessage = nil
            }
        }
    }
}

/// 初期設定・権限ガイダンスウィンドウ
struct OnboardingView: View {
    @ObservedObject var model: OnboardingViewModel

    var body: some View {
        VStack(spacing: 0) {
            headerSection
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    stepCuaDriverCard
                    stepAccessibilityCard
                    stepScreenRecordingCard
                    stepStatusAndQuickConfigCard
                    stepActiveClientsCard
                }
                .padding(18)
            }
            Divider()
            footerBar
        }
        .frame(width: 600, height: 700)
        .onAppear { model.startPolling() }
        .onDisappear { model.stopPolling() }
    }

    private var headerSection: some View {
        HStack(spacing: 14) {
            if let icon = NSApp.applicationIconImage {
                Image(nsImage: icon)
                    .resizable()
                    .frame(width: 52, height: 52)
                    .cornerRadius(12)
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("CuaSkyBridge")
                        .font(.title2.bold())
                    Text("v\(model.snapshot.bridgeVersion)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                }
                Text("非干渉マルチディスプレイ & 別Space 対応 MCP ブリッジ")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            overallBadge
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var overallBadge: some View {
        let unhealthyBridge = (model.hasConfiguredLaunchAgent || model.launchAgentRunning) && !model.snapshot.httpHealthy
        let ready = model.snapshot.isFullyReady && !unhealthyBridge
        let badgeColor: Color = ready ? .green : .orange
        let badgeText: String
        if unhealthyBridge {
            badgeText = model.launchAgentRunning ? "HTTPブリッジ応答なし" : "HTTPブリッジ停止中"
        } else {
            badgeText = ready ? "全機能利用可能" : "追加設定で全機能解放"
        }
        return HStack(spacing: 6) {
            Circle()
                .fill(badgeColor)
                .frame(width: 9, height: 9)
            Text(badgeText)
                .font(.caption.weight(.semibold))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(badgeColor.opacity(0.14), in: Capsule())
    }

    private var stepCuaDriverCard: some View {
        StepCard(
            stepNumber: 1,
            title: "Cua Driver 本体（土台ドライバ）",
            statusText: model.snapshot.cuaExecutable ? "接続済み (\(model.snapshot.cuaVersion))" : "未検出",
            isOK: model.snapshot.cuaExecutable
        ) {
            Text("既存の CuaDriver.app を使ってバックグラウンド操作や仮想ディスプレイ管理を行います。")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text("検出パス: \(model.snapshot.cuaBin)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            HStack(spacing: 6) {
                Image(systemName: model.snapshot.cuaExistingProfileGranted ? "checkmark.shield.fill" : "exclamationmark.shield")
                    .foregroundStyle(model.snapshot.cuaExistingProfileGranted ? Color.green : Color.orange)
                Text(
                    model.snapshot.cuaExistingProfileGranted
                        ? "既存Chromeプロファイル CDP 接続 (--grant existing-profile): 許可済み"
                        : "既存Chromeプロファイル CDP 接続: 未設定（LaunchAgent で --grant existing-profile 推奨）"
                )
                    .font(.caption2)
                    .foregroundStyle(model.snapshot.cuaExistingProfileGranted ? Color.secondary : Color.orange)
            }
            if !model.snapshot.cuaExecutable {
                HStack {
                    Button("インストールコマンドをコピー") {
                        model.copyCuaInstallCommand()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
    }

    private var stepAccessibilityCard: some View {
        StepCard(
            stepNumber: 2,
            title: "アクセシビリティ権限（別Space ネイティブ操作）",
            statusText: model.snapshot.bridgeAXTrusted ? "許可済み" : "未許可（追加推奨）",
            isOK: model.snapshot.bridgeAXTrusted
        ) {
            Text("別のデスクトップ（Space）に置かれたネイティブアプリのボタン押下や値入力を、画面を切り替えずに実行する（cua_sky_offspace_ax）ために必要です。")
                .font(.caption)
                .foregroundStyle(.secondary)
            if !model.snapshot.bridgeAXTrusted {
                Text("※ リストに CuaSkyBridge が無い場合は、画面右下の「+」から「アプリケーション」内の CuaSkyBridge.app を追加して ON にしてください。")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                Button("権限をリクエスト") {
                    model.requestAccessibilityPermission()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.snapshot.bridgeAXTrusted)

                Button("システム設定を開く") {
                    model.openSystemSettings(anchor: "Privacy_Accessibility")
                }
                .buttonStyle(.bordered)

                Button("Finderで場所を表示") {
                    model.revealAppInFinder()
                }
                .buttonStyle(.bordered)
            }
        }
    }

    private var stepScreenRecordingCard: some View {
        StepCard(
            stepNumber: 3,
            title: "画面収録権限（サブディスプレイ直接キャプチャ）",
            statusText: model.snapshot.bridgeScreenRecording ? "許可済み" : "未許可（メイン画面のみフォールバック稼働）",
            isOK: model.snapshot.bridgeScreenRecording
        ) {
            Text("メイン以外のサブディスプレイや仮想ディスプレイ全体を直接キャプチャ（cua_sky_capture_display）するために必要です。メイン画面は未許可でも CuaDriver.app 経由で自動動作します。")
                .font(.caption)
                .foregroundStyle(.secondary)
            if !model.snapshot.bridgeScreenRecording {
                Text(
                    model.launchAgentLabel != nil
                        ? "※ macOS の仕様上、スイッチを ON にしたあと下の「ブリッジを再起動（権限反映）」を押すと反映されます。"
                        : "※ macOS の仕様上、スイッチを ON にしたあとアプリを一度終了して開き直すと反映されます。"
                )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 8) {
                Button("権限をリクエスト") {
                    model.requestScreenRecordingPermission()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.snapshot.bridgeScreenRecording)

                Button("システム設定を開く") {
                    model.openSystemSettings(anchor: "Privacy_ScreenCapture")
                }
                .buttonStyle(.bordered)
            }
        }
    }

    private var stepStatusAndQuickConfigCard: some View {
        let bridgeStatusText: String
        let bridgeIsOK: Bool
        if model.snapshot.httpHealthy {
            bridgeStatusText = "HTTPブリッジ稼働中 (:\(model.httpPort))"
            bridgeIsOK = true
        } else if model.launchAgentRunning {
            bridgeStatusText = "HTTPブリッジ応答なし (:\(model.httpPort))"
            bridgeIsOK = false
        } else if model.hasConfiguredLaunchAgent {
            bridgeStatusText = "HTTPブリッジ停止中 (:\(model.httpPort))"
            bridgeIsOK = false
        } else {
            bridgeStatusText = "ローカル stdio 待機"
            bridgeIsOK = model.snapshot.cuaExecutable
        }

        return StepCard(
            stepNumber: 4,
            title: "現在の画面・ブリッジ稼働状況と MCP 設定",
            statusText: bridgeStatusText,
            isOK: bridgeIsOK
        ) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Label(
                        "ディスプレイ: \(model.snapshot.displays.count)台",
                        systemImage: "display.2"
                    )
                    Spacer()
                    Text("現在の Space ID: \(model.snapshot.activeSpaceID.map(String.init) ?? "-")")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                .font(.caption)

                ForEach(model.snapshot.displays, id: \.displayID) { d in
                    Text("• ID \(d.displayID)\(d.isMain ? " (メイン)" : "") — \(Int(d.width))×\(Int(d.height)) @ \(String(format: "%.1f", d.scaleFactor))x / Space \(d.currentSpaceID.map(String.init) ?? "-")")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }

                if let actionMsg = model.actionMessage {
                    Text(actionMsg)
                        .font(.caption2)
                        .foregroundStyle(.blue)
                        .padding(.top, 2)
                }
                if let copied = model.copiedMessage {
                    Text("✓ \(copied)")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.green)
                }
            }

            HStack(spacing: 8) {
                Button("MCP 設定 JSON をコピー") {
                    model.copyMCPConfigSnippet()
                }
                .buttonStyle(.bordered)

                if model.hasConfiguredLaunchAgent && !model.snapshot.httpHealthy && !model.launchAgentRunning {
                    Button(model.isRestarting ? "起動中..." : "HTTPブリッジを起動") {
                        model.startLaunchAgent()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isRestarting)
                } else if let label = model.launchAgentLabel, !label.isEmpty {
                    Button(model.isRestarting ? "再起動中..." : "ブリッジを再起動（権限反映）") {
                        model.restartLaunchAgent()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.isRestarting)
                }
            }
            .padding(.top, 4)
        }
    }

    private var stepActiveClientsCard: some View {
        let clients = model.snapshot.activeClients
        let anyRunning = clients.contains { $0.activeToolName != nil }
        let clientStatus: String
        if anyRunning {
            clientStatus = "⚡ 実行中 (\(clients.count)件)"
        } else if !clients.isEmpty {
            clientStatus = "\(clients.count)件接続中"
        } else {
            clientStatus = "待機中 (0件)"
        }

        return StepCard(
            stepNumber: 5,
            title: "接続中クライアントと利用状況",
            statusText: clientStatus,
            isOK: !clients.isEmpty || model.snapshot.httpHealthy
        ) {
            if clients.isEmpty {
                Text("現在接続中のクライアントはありません（Antigravity やリモートクライアントが接続するとリアルタイム表示されます）。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(clients) { client in
                        HStack(alignment: .top, spacing: 8) {
                            Text(client.transport.uppercased())
                                .font(.caption2.bold().monospaced())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    (client.transport == "http" ? Color.blue : Color.purple).opacity(0.16),
                                    in: Capsule()
                                )
                                .foregroundStyle(client.transport == "http" ? Color.blue : Color.purple)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(client.clientName + (client.clientVersion.map { " (\($0))" } ?? ""))
                                        .font(.caption.weight(.semibold))
                                    Text("• \(client.remoteAddress ?? client.parentProcessName ?? "pid \(client.ownerPID)")")
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Text(client.statusSummary())
                                    .font(.caption2)
                                    .foregroundStyle(client.activeToolName != nil ? Color.orange : Color.secondary)
                            }
                            Spacer()
                        }
                        .padding(8)
                        .background(Color.secondary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
        }
    }

    private var footerBar: some View {
        HStack {
            Text("設定を変更したら数秒以内に状態が自動更新されます")
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Button("今すぐ再確認") {
                Task { await model.refresh(forceReloadVersion: true) }
            }
            .buttonStyle(.bordered)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

private struct StepCard<Content: View>: View {
    let stepNumber: Int
    let title: String
    let statusText: String
    let isOK: Bool
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                Text("\(stepNumber)")
                    .font(.caption.bold())
                    .foregroundStyle(.white)
                    .frame(width: 20, height: 20)
                    .background(isOK ? Color.green : Color.accentColor, in: Circle())

                Text(title)
                    .font(.headline)

                Spacer()

                HStack(spacing: 4) {
                    Image(systemName: isOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(isOK ? Color.green : Color.orange)
                    Text(statusText)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(isOK ? Color.primary : Color.orange)
                }
            }

            content
                .padding(.leading, 28)
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.18), lineWidth: 1)
        )
    }
}
