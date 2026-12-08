import AppKit
import CuaSkyBridgeCore
import Darwin
import Foundation
import SwiftUI

extension Notification.Name {
    static let cuaSkyOpenSetup = Notification.Name("io.github.kamihicouki.cua-sky-bridge.openSetup")
}

/// メニューバー常駐および初期設定ウィンドウを管理する AppKit コントローラ
/// 同期メインスレッド（`NSApp.run()`）から直接実行され、MainActor 非同期ジョブと競合しない設計。
@MainActor
final class MenuBarAppController: NSObject, NSApplicationDelegate, NSMenuDelegate, NSWindowDelegate {
    private let cuaBin: String
    private let httpHost: String
    private let httpPort: UInt16
    private let launchAgentLabel: String?
    private let launchAgentPlistPath: String?
    private let httpServer: HTTPBridgeServer?
    private let showWindowOnLaunch: Bool

    private final class MenuActionPayload: NSObject {
        let sessionID: String?
        let clientKey: String
        let transport: String
        let displayName: String
        let remoteAddress: String?

        init(
            sessionID: String? = nil,
            clientKey: String,
            transport: String,
            displayName: String,
            remoteAddress: String? = nil
        ) {
            self.sessionID = sessionID
            self.clientKey = clientKey
            self.transport = transport
            self.displayName = displayName
            self.remoteAddress = remoteAddress
        }
    }

    private var statusItem: NSStatusItem?
    private var setupWindow: NSWindow?
    private var viewModel: OnboardingViewModel?
    private weak var openMenu: NSMenu?
    private var lastObservedHTTPHealthy: Bool
    private var lastObservedAgentRunning: Bool
    private var lastObservedClients: [ClientConnectionInfo] = []
    private var lastObservedPolicy: AccessPolicyState = AccessControlService.shared.currentState()
    private var lastObservedStagedCount: Int = 0
    private var activityMonitorTask: Task<Void, Never>?
    private var lockFD: Int32
    private var signalSources: [DispatchSourceSignal] = []

    init(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        launchAgentLabel: String? = nil,
        launchAgentPlistPath: String? = nil,
        httpServer: HTTPBridgeServer? = nil,
        showWindowOnLaunch: Bool,
        lockFD: Int32
    ) {
        self.cuaBin = cuaBin
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.launchAgentLabel = launchAgentLabel
        self.launchAgentPlistPath = launchAgentPlistPath
        self.httpServer = httpServer
        self.showWindowOnLaunch = showWindowOnLaunch
        self.lastObservedHTTPHealthy = (httpServer != nil)
        self.lastObservedAgentRunning = (httpServer != nil)
        self.lockFD = lockFD
        super.init()
    }

    /// キャッシュディレクトリパス
    nonisolated private static func cacheDirectoryPath() -> URL {
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// ロックファイルパス
    nonisolated private static func lockFilePath() -> String {
        cacheDirectoryPath().appendingPathComponent("menubar.lock").path
    }

    /// 通知オブザーバー登録完了を通知するファイルパス
    nonisolated private static func readyObserverFilePath() -> String {
        cacheDirectoryPath().appendingPathComponent("menubar.ready").path
    }

    /// 単一 GUI/メニューバーインスタンス用ロックを非ブロッキングで1回だけ取得する
    nonisolated static func tryAcquireGUILock() -> Int32? {
        let fd = Darwin.open(lockFilePath(), O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return nil }

        var lock = Darwin.flock()
        lock.l_type = Int16(F_WRLCK)
        lock.l_whence = Int16(SEEK_SET)
        lock.l_start = 0
        lock.l_len = 0
        if fcntl(fd, F_SETLK, &lock) != 0 {
            Darwin.close(fd)
            return nil
        }
        try? FileManager.default.removeItem(atPath: readyObserverFilePath())
        return fd
    }

    /// ロックを取得せずに現在の保持プロセス PID を返す（自身がロック未保持の状態で呼ぶこと）
    nonisolated static func lockHolderPID() -> pid_t? {
        let fd = Darwin.open(lockFilePath(), O_RDONLY)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var lock = Darwin.flock()
        lock.l_type = Int16(F_WRLCK)
        lock.l_whence = Int16(SEEK_SET)
        lock.l_start = 0
        lock.l_len = 0
        guard fcntl(fd, F_GETLK, &lock) == 0,
              lock.l_type != Int16(F_UNLCK),
              lock.l_pid > 0
        else {
            return nil
        }
        return lock.l_pid
    }

    /// ロックを取得せずに他プロセスが `menubar.lock` を保持しているか確認する（自身がロック未保持の状態で呼ぶこと）
    nonisolated static func isLockHeldByAnotherProcess() -> Bool {
        lockHolderPID() != nil
    }

    /// 別インスタンスが `menubar.lock` を掴み、かつ通知オブザーバー登録を完了するまで待機する
    nonisolated static func waitForAnotherInstanceReady(timeoutSeconds: TimeInterval = 5.0) -> Bool {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        let readyPath = readyObserverFilePath()
        while Date() < deadline {
            if let holderPID = lockHolderPID(),
               let readyText = try? String(contentsOfFile: readyPath, encoding: .utf8),
               readyText.trimmingCharacters(in: .whitespacesAndNewlines) == String(holderPID)
            {
                return true
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        return false
    }

    /// 既存メニューバー常駐側へ設定ウィンドウ表示通知を送る
    nonisolated static func postOpenSetupNotification() {
        DistributedNotificationCenter.default().postNotificationName(
            .cuaSkyOpenSetup,
            object: nil,
            userInfo: nil,
            deliverImmediately: true
        )
    }

    /// NSApplication.delegate は weak 参照のため、強参照を静的プロパティに保持する
    private static var activeController: MenuBarAppController?

    /// GUI モードを起動する（ロック取得に失敗した場合は UI を起動せず false を返す）
    @discardableResult
    static func runIfLockAcquired(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        launchAgentLabel: String? = nil,
        launchAgentPlistPath: String? = nil,
        httpServer: HTTPBridgeServer? = nil,
        showWindowOnLaunch: Bool
    ) -> Bool {
        guard let fd = tryAcquireGUILock() else {
            if httpServer == nil {
                // 既存の常駐 GUI へウィンドウ前面表示を依頼して終了
                postOpenSetupNotification()
                RunLoop.current.run(until: Date().addingTimeInterval(0.05))
            } else {
                fputs("[cua-sky-bridge] menubar UI is already owned by another instance; continuing HTTP server in headless mode.\n", stderr)
            }
            return false
        }

        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let controller = MenuBarAppController(
            cuaBin: cuaBin,
            httpHost: httpHost,
            httpPort: httpPort,
            launchAgentLabel: launchAgentLabel,
            launchAgentPlistPath: launchAgentPlistPath,
            httpServer: httpServer,
            showWindowOnLaunch: showWindowOnLaunch,
            lockFD: fd
        )
        Self.activeController = controller
        app.delegate = controller
        app.run()
        Self.activeController = nil
        return true
    }

    // MARK: - NSApplicationDelegate

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupStatusItem()
        installSignalHandlers()
        startActivityMonitor()

        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(handleOpenSetupNotification),
            name: .cuaSkyOpenSetup,
            object: nil
        )
        try? "\(getpid())".write(toFile: Self.readyObserverFilePath(), atomically: true, encoding: .utf8)

        if showWindowOnLaunch {
            openSetupWindow()
        }

        if httpServer == nil {
            let label = launchAgentLabel
            Task { [weak self] in
                guard let self else { return }
                let snap = await BridgeDiagnostics.collect(
                    cuaBin: cuaBin,
                    httpHost: httpHost,
                    httpPort: httpPort,
                    inProcessHTTPHealthy: nil
                )
                let agentRunning: Bool
                if let label, !label.isEmpty {
                    agentRunning = await Task.detached(priority: .utility) {
                        LaunchAgentDiscovery.isAgentRunning(label: label)
                    }.value
                } else {
                    agentRunning = false
                }
                self.lastObservedHTTPHealthy = snap.httpHealthy
                self.lastObservedAgentRunning = agentRunning
                self.applySnapshotToStatusTooltip(snap)
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openSetupWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        activityMonitorTask?.cancel()
        activityMonitorTask = nil
        let readyPath = Self.readyObserverFilePath()
        if let text = try? String(contentsOfFile: readyPath, encoding: .utf8),
           text.trimmingCharacters(in: .whitespacesAndNewlines) == String(getpid())
        {
            try? FileManager.default.removeItem(atPath: readyPath)
        }
        if lockFD >= 0 {
            Darwin.close(lockFD)
            lockFD = -1
        }
    }

    // MARK: - Status Bar & Menu

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            let symbol = NSImage(
                systemSymbolName: "rectangle.on.rectangle.angled",
                accessibilityDescription: "CuaSkyBridge"
            )
            symbol?.isTemplate = true
            button.image = symbol
            button.toolTip = httpServer != nil
                ? "CuaSkyBridge — HTTPブリッジ稼働中 (\(httpHost):\(httpPort))"
                : "CuaSkyBridge — クリックして状態と初期設定を開く"
        }

        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        self.statusItem = item
    }

    private func startActivityMonitor() {
        activityMonitorTask?.cancel()
        activityMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                let (clients, policy, stagedCount) = await Task.detached(priority: .utility) {
                    let c = ClientActivityRegistry.shared.listActiveClients()
                    let p = AccessControlService.shared.currentState()
                    let s = await WorkspaceSessionService.shared.listStagedWindows().count
                    return (c, p, s)
                }.value
                if Task.isCancelled { break }
                await MainActor.run {
                    guard let self else { return }
                    let changed = (self.lastObservedClients != clients)
                        || (self.lastObservedPolicy != policy)
                        || (self.lastObservedStagedCount != stagedCount)
                    self.lastObservedClients = clients
                    self.lastObservedPolicy = policy
                    self.lastObservedStagedCount = stagedCount
                    self.updateStatusItemBadge(clients: clients, policy: policy)
                    if changed, let menu = self.openMenu {
                        self.rebuildMenu(menu)
                    }
                }
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    private func updateStatusItemBadge(clients: [ClientConnectionInfo], policy: AccessPolicyState) {
        guard let button = statusItem?.button else { return }
        if policy.globalExecutionMode == .paused {
            button.title = " ⏸"
        } else if !policy.pendingRules.isEmpty {
            button.title = " 🔔\(policy.pendingRules.count)"
        } else if clients.contains(where: { $0.activeToolName != nil }) {
            button.title = " ⚡\(clients.count)"
        } else if policy.globalExecutionMode == .readOnly {
            button.title = clients.isEmpty ? " 👁" : " 👁\(clients.count)"
        } else if !clients.isEmpty {
            button.title = " \(clients.count)"
        } else {
            button.title = ""
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        self.openMenu = menu
        lastObservedClients = ClientActivityRegistry.shared.listActiveClients()
        lastObservedPolicy = AccessControlService.shared.currentState()
        updateStatusItemBadge(clients: lastObservedClients, policy: lastObservedPolicy)
        rebuildMenu(menu)
        let label = launchAgentLabel
        let inProcess = (httpServer != nil)
        Task { [weak self] in
            guard let self else { return }
            let snap = await BridgeDiagnostics.collect(
                cuaBin: cuaBin,
                httpHost: httpHost,
                httpPort: httpPort,
                inProcessHTTPHealthy: inProcess ? true : nil
            )
            let policy = AccessControlService.shared.currentState()
            let agentRunning: Bool
            if inProcess {
                agentRunning = true
            } else if let label, !label.isEmpty {
                agentRunning = await Task.detached(priority: .utility) {
                    LaunchAgentDiscovery.isAgentRunning(label: label)
                }.value
            } else {
                agentRunning = false
            }
            let changed = (self.lastObservedHTTPHealthy != snap.httpHealthy)
                || (self.lastObservedAgentRunning != agentRunning)
                || (self.lastObservedClients != snap.activeClients)
                || (self.lastObservedPolicy != policy)
                || (self.lastObservedStagedCount != snap.stagedWindowCount)
            self.lastObservedHTTPHealthy = snap.httpHealthy
            self.lastObservedAgentRunning = agentRunning
            self.lastObservedClients = snap.activeClients
            self.lastObservedPolicy = policy
            self.lastObservedStagedCount = snap.stagedWindowCount
            self.updateStatusItemBadge(clients: snap.activeClients, policy: policy)
            if changed, self.openMenu === menu {
                self.rebuildMenu(menu)
            }
            self.applySnapshotToStatusTooltip(snap, policy: policy)
        }
    }

    func menuDidClose(_ menu: NSMenu) {
        if self.openMenu === menu {
            self.openMenu = nil
        }
    }

    private func applySnapshotToStatusTooltip(_ snap: BridgeStatusSnapshot, policy: AccessPolicyState? = nil) {
        let currentPolicy = policy ?? lastObservedPolicy
        let modePart: String
        switch currentPolicy.globalExecutionMode {
        case .normal:
            modePart = snap.httpHealthy ? "HTTP稼働中 (:\(httpPort))" : "ローカル待機"
        case .readOnly:
            modePart = "👁読み取り専用"
        case .paused:
            modePart = "⏸一時停止中"
        }
        let axPart = snap.bridgeAXTrusted ? "AX:OK" : "AX:未許可"
        let scrPart = snap.bridgeScreenRecording ? "画面収録:OK" : "画面収録:メインのみ"
        let clientPart: String
        if !currentPolicy.pendingRules.isEmpty {
            clientPart = "承認待ち: \(currentPolicy.pendingRules.count)件"
        } else if snap.activeClients.isEmpty {
            clientPart = "接続: 0件"
        } else {
            let names = snap.activeClients.prefix(2).map(\.clientName).joined(separator: ", ")
            let suffix = snap.activeClients.count > 2 ? " ほか\(snap.activeClients.count - 2)件" : ""
            clientPart = "接続: \(snap.activeClients.count)件 (\(names)\(suffix))"
        }
        statusItem?.button?.toolTip = "CuaSkyBridge \(snap.bridgeVersion) — \(modePart) / \(axPart) / \(scrPart) / \(clientPart)"
    }

    private func rebuildMenu(_ menu: NSMenu) {
        menu.removeAllItems()

        let axOK = AXIsProcessTrusted()
        let scrOK = CGPreflightScreenCaptureAccess()
        let cuaOK = FileManager.default.isExecutableFile(atPath: cuaBin)
        let displays = TopologyService.collectDisplays()
        let spaceID = SkyLightBridge.shared.activeSpaceID()

        let effectiveHTTPHealthy = (httpServer != nil) || lastObservedHTTPHealthy
        let effectiveAgentRunning = (httpServer != nil) || lastObservedAgentRunning
        let hasStoppedLaunchAgent = (!effectiveHTTPHealthy && !effectiveAgentRunning && launchAgentPlistPath != nil)
        let statusTitle: String
        if effectiveHTTPHealthy {
            statusTitle = "● HTTPブリッジ稼働中 (\(httpHost):\(httpPort))"
        } else if effectiveAgentRunning, launchAgentLabel?.isEmpty == false {
            statusTitle = "⚠️ HTTPブリッジ応答なし (\(httpHost):\(httpPort))"
        } else if hasStoppedLaunchAgent {
            statusTitle = "⚠️ HTTPブリッジ停止中 (\(httpHost):\(httpPort))"
        } else {
            statusTitle = "○ CuaSkyBridge（スタンドアロン表示）"
        }
        let titleItem = NSMenuItem(
            title: statusTitle,
            action: nil,
            keyEquivalent: ""
        )
        titleItem.isEnabled = false
        menu.addItem(titleItem)

        let cuaItem = NSMenuItem(
            title: cuaOK ? "✅ cua-driver 接続可能" : "❌ cua-driver 未検出",
            action: nil,
            keyEquivalent: ""
        )
        cuaItem.isEnabled = false
        menu.addItem(cuaItem)

        let dispItem = NSMenuItem(
            title: "🖥 ディスプレイ: \(displays.count)台 / Space: \(spaceID.map(String.init) ?? "-")",
            action: nil,
            keyEquivalent: ""
        )
        dispItem.isEnabled = false
        menu.addItem(dispItem)

        let axItem = NSMenuItem(
            title: axOK ? "✅ アクセシビリティ: 許可済み" : "⚠️ アクセシビリティ: 未許可（設定を開く）",
            action: axOK ? nil : #selector(openAccessibilitySettings),
            keyEquivalent: ""
        )
        axItem.target = self
        axItem.isEnabled = !axOK
        menu.addItem(axItem)

        let scrItem = NSMenuItem(
            title: scrOK ? "✅ 画面収録: 許可済み" : "⚠️ 画面収録: 未許可（設定を開く）",
            action: scrOK ? nil : #selector(openScreenRecordingSettings),
            keyEquivalent: ""
        )
        scrItem.target = self
        scrItem.isEnabled = !scrOK
        menu.addItem(scrItem)

        menu.addItem(.separator())

        let clientsHeader = NSMenuItem(
            title: "📡 接続中クライアント (\(lastObservedClients.count)件)",
            action: nil,
            keyEquivalent: ""
        )
        clientsHeader.isEnabled = false
        menu.addItem(clientsHeader)

        if lastObservedClients.isEmpty {
            let emptyItem = NSMenuItem(title: "  接続中のクライアントはありません", action: nil, keyEquivalent: "")
            emptyItem.isEnabled = false
            menu.addItem(emptyItem)
        } else {
            for client in lastObservedClients.prefix(6) {
                let badge = client.transport.uppercased()
                let origin = client.remoteAddress ?? client.parentProcessName ?? "pid \(client.ownerPID)"
                let ruleTag: String
                switch lastObservedPolicy.rules[client.clientKey]?.decision {
                case .readOnly: ruleTag = " [読取専用]"
                case .deny: ruleTag = " [ブロック中]"
                default: ruleTag = ""
                }
                let line = "  [\(badge)] \(client.clientName) (\(origin))\(ruleTag) — \(client.statusSummary())"
                let clientItem = NSMenuItem(title: line, action: nil, keyEquivalent: "")
                clientItem.submenu = buildActiveClientSubmenu(for: client)
                menu.addItem(clientItem)
            }
            if lastObservedClients.count > 6 {
                let moreItem = NSMenuItem(
                    title: "  … ほか \(lastObservedClients.count - 6) 件",
                    action: nil,
                    keyEquivalent: ""
                )
                moreItem.isEnabled = false
                menu.addItem(moreItem)
            }
        }

        let pendingList = lastObservedPolicy.pendingRules
        if !pendingList.isEmpty {
            menu.addItem(.separator())
            let pendingHeader = NSMenuItem(title: "🔔 承認待ちクライアント (\(pendingList.count)件)", action: nil, keyEquivalent: "")
            pendingHeader.isEnabled = false
            menu.addItem(pendingHeader)
            for rule in pendingList.prefix(5) {
                let addr = rule.remoteAddress.map { " (\($0))" } ?? ""
                let item = NSMenuItem(title: "  [\(rule.transport.uppercased())] \(rule.displayName)\(addr)", action: nil, keyEquivalent: "")
                item.submenu = buildRuleSubmenu(for: rule, isPending: true)
                menu.addItem(item)
            }
        }

        let blockedList = lastObservedPolicy.blockedRules
        if !blockedList.isEmpty {
            menu.addItem(.separator())
            let blockedHeader = NSMenuItem(title: "🚫 ブロック中 (\(blockedList.count)件)", action: nil, keyEquivalent: "")
            blockedHeader.isEnabled = false
            menu.addItem(blockedHeader)
            for rule in blockedList.prefix(5) {
                let item = NSMenuItem(title: "  [\(rule.transport.uppercased())] \(rule.displayName)", action: nil, keyEquivalent: "")
                item.submenu = buildRuleSubmenu(for: rule, isPending: false)
                menu.addItem(item)
            }
        }

        menu.addItem(.separator())

        let modeMenu = NSMenu()
        let normalModeItem = NSMenuItem(title: "▶ 通常稼働", action: #selector(setNormalModeFromMenu), keyEquivalent: "")
        normalModeItem.target = self
        normalModeItem.state = lastObservedPolicy.globalExecutionMode == .normal ? .on : .off
        modeMenu.addItem(normalModeItem)

        let readOnlyModeItem = NSMenuItem(title: "👁 読み取り専用（観察モード）", action: #selector(setReadOnlyModeFromMenu), keyEquivalent: "")
        readOnlyModeItem.target = self
        readOnlyModeItem.state = lastObservedPolicy.globalExecutionMode == .readOnly ? .on : .off
        modeMenu.addItem(readOnlyModeItem)

        let pauseModeItem = NSMenuItem(title: "⏸ 緊急一時停止（全ツール拒否）", action: #selector(setPausedModeFromMenu), keyEquivalent: "")
        pauseModeItem.target = self
        pauseModeItem.state = lastObservedPolicy.globalExecutionMode == .paused ? .on : .off
        modeMenu.addItem(pauseModeItem)

        modeMenu.addItem(.separator())

        let approvalToggle = NSMenuItem(
            title: "🔒 新規クライアントを承認制にする",
            action: #selector(toggleApprovalModeFromMenu),
            keyEquivalent: ""
        )
        approvalToggle.target = self
        approvalToggle.state = lastObservedPolicy.accessMode == .approvalRequired ? .on : .off
        modeMenu.addItem(approvalToggle)

        let modeTitle: String
        switch lastObservedPolicy.globalExecutionMode {
        case .normal: modeTitle = "🛡 実行モード: 通常稼働"
        case .readOnly: modeTitle = "👁 実行モード: 読み取り専用"
        case .paused: modeTitle = "⏸ 実行モード: 緊急一時停止中"
        }
        let controlItem = NSMenuItem(title: modeTitle, action: nil, keyEquivalent: "")
        controlItem.submenu = modeMenu
        menu.addItem(controlItem)

        if lastObservedStagedCount > 0 {
            let restoreItem = NSMenuItem(
                title: "🪟 退避中ウィンドウ (\(lastObservedStagedCount)件) を元の画面へ戻す",
                action: #selector(restoreStagedWindowsFromMenu),
                keyEquivalent: ""
            )
            restoreItem.target = self
            menu.addItem(restoreItem)
        }

        menu.addItem(.separator())

        let setupItem = NSMenuItem(
            title: "初期設定・権限ガイドを開く…",
            action: #selector(openSetupWindow),
            keyEquivalent: ","
        )
        setupItem.target = self
        menu.addItem(setupItem)

        if hasStoppedLaunchAgent {
            let startItem = NSMenuItem(
                title: "HTTPブリッジを起動（常駐開始）",
                action: #selector(startLaunchAgentFromMenu),
                keyEquivalent: "s"
            )
            startItem.target = self
            menu.addItem(startItem)
        } else if let label = launchAgentLabel, !label.isEmpty {
            let restartItem = NSMenuItem(
                title: "ブリッジを再起動（権限反映）",
                action: #selector(restartLaunchAgent),
                keyEquivalent: "r"
            )
            restartItem.target = self
            menu.addItem(restartItem)
        }

        menu.addItem(.separator())

        let quitTitle: String
        if httpServer != nil {
            quitTitle = (launchAgentLabel?.isEmpty == false)
                ? "HTTPブリッジを停止して常駐解除"
                : "HTTPブリッジを停止して終了"
        } else {
            quitTitle = "終了"
        }
        let quitItem = NSMenuItem(title: quitTitle, action: #selector(quitFromMenu), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)
    }

    // MARK: - Window & Actions

    @objc private func handleOpenSetupNotification() {
        openSetupWindow()
    }

    @objc func openSetupWindow() {
        if setupWindow == nil {
            let vm = OnboardingViewModel(
                cuaBin: cuaBin,
                httpHost: httpHost,
                httpPort: httpPort,
                inProcessHTTPServer: httpServer != nil,
                launchAgentLabel: launchAgentLabel,
                launchAgentPlistPath: launchAgentPlistPath,
                onStartLaunchAgent: { [weak self] in
                    self?.handoffToLaunchAgent()
                },
                onDisconnectSession: { [weak self] sessionID in
                    if !sessionID.hasPrefix("stdio-"), let server = self?.httpServer {
                        _ = await server.disconnectSession(sessionID)
                    } else {
                        try? AccessControlService.shared.requestSessionDisconnect(sessionID: sessionID)
                    }
                    await self?.syncClientStatusImmediately()
                },
                onDisconnectClient: { [weak self] clientKey in
                    if let server = self?.httpServer {
                        _ = await server.disconnectClient(clientKey: clientKey)
                    }
                    await self?.syncClientStatusImmediately()
                }
            )
            let rootView = OnboardingView(model: vm)
            let hosting = NSHostingController(rootView: rootView)
            let win = NSWindow(contentViewController: hosting)
            win.title = "CuaSkyBridge 初期設定と状態"
            win.styleMask = [.titled, .closable, .miniaturizable]
            win.isReleasedWhenClosed = false
            win.delegate = self
            win.center()
            self.viewModel = vm
            self.setupWindow = win
        }

        setupWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func openAccessibilitySettings() {
        let options = [("AXTrustedCheckOptionPrompt" as CFString): kCFBooleanTrue!] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func openScreenRecordingSettings() {
        _ = CGRequestScreenCaptureAccess()
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: - Client Access Control Menu Actions

    private func buildActiveClientSubmenu(for client: ClientConnectionInfo) -> NSMenu {
        let sub = NSMenu()
        let payload = MenuActionPayload(
            sessionID: client.id,
            clientKey: client.clientKey,
            transport: client.transport,
            displayName: client.clientName,
            remoteAddress: client.remoteAddress
        )

        let disconnectItem = NSMenuItem(
            title: "⚡ この接続を今すぐ切断",
            action: #selector(disconnectClientSessionFromMenu(_:)),
            keyEquivalent: ""
        )
        disconnectItem.target = self
        disconnectItem.representedObject = payload
        sub.addItem(disconnectItem)

        sub.addItem(.separator())

        let isRO = (lastObservedPolicy.rules[client.clientKey]?.decision == .readOnly)
        if isRO {
            let allowItem = NSMenuItem(
                title: "✅ 通常許可（フル操作）に戻す",
                action: #selector(allowClientFromMenu(_:)),
                keyEquivalent: ""
            )
            allowItem.target = self
            allowItem.representedObject = payload
            sub.addItem(allowItem)
        } else {
            let roItem = NSMenuItem(
                title: "👁 このクライアントを読み取り専用にする",
                action: #selector(readOnlyClientFromMenu(_:)),
                keyEquivalent: ""
            )
            roItem.target = self
            roItem.representedObject = payload
            sub.addItem(roItem)
        }

        let blockItem = NSMenuItem(
            title: "🚫 このクライアントをブロック（切断＆再接続拒否）",
            action: #selector(blockClientFromMenu(_:)),
            keyEquivalent: ""
        )
        blockItem.target = self
        blockItem.representedObject = payload
        sub.addItem(blockItem)

        return sub
    }

    private func buildRuleSubmenu(for rule: ClientAccessRule, isPending: Bool) -> NSMenu {
        let sub = NSMenu()
        let payload = MenuActionPayload(
            sessionID: nil,
            clientKey: rule.clientKey,
            transport: rule.transport,
            displayName: rule.displayName,
            remoteAddress: rule.remoteAddress
        )

        let allowItem = NSMenuItem(
            title: isPending ? "✅ 許可する（通常操作）" : "✅ ブロック解除して許可",
            action: #selector(allowClientFromMenu(_:)),
            keyEquivalent: ""
        )
        allowItem.target = self
        allowItem.representedObject = payload
        sub.addItem(allowItem)

        let roItem = NSMenuItem(
            title: "👁 読み取り専用で許可する",
            action: #selector(readOnlyClientFromMenu(_:)),
            keyEquivalent: ""
        )
        roItem.target = self
        roItem.representedObject = payload
        sub.addItem(roItem)

        if isPending {
            let denyItem = NSMenuItem(
                title: "🚫 拒否（ブロック）する",
                action: #selector(blockClientFromMenu(_:)),
                keyEquivalent: ""
            )
            denyItem.target = self
            denyItem.representedObject = payload
            sub.addItem(denyItem)
        } else {
            let removeItem = NSMenuItem(
                title: "🗑 ルールを削除",
                action: #selector(removeClientRuleFromMenu(_:)),
                keyEquivalent: ""
            )
            removeItem.target = self
            removeItem.representedObject = payload
            sub.addItem(removeItem)
        }

        return sub
    }

    private func syncClientStatusImmediately() async {
        let (clients, policy, staged) = await Task.detached(priority: .userInitiated) {
            let c = ClientActivityRegistry.shared.listActiveClients()
            let p = AccessControlService.shared.currentState()
            let s = await WorkspaceSessionService.shared.listStagedWindows().count
            return (c, p, s)
        }.value
        self.lastObservedClients = clients
        self.lastObservedPolicy = policy
        self.lastObservedStagedCount = staged
        self.updateStatusItemBadge(clients: clients, policy: policy)
        if let menu = self.openMenu {
            self.rebuildMenu(menu)
        }
        await self.viewModel?.refresh(forceReloadVersion: false)
    }

    private func performPolicyUpdate(_ action: () throws -> Void) -> Bool {
        do {
            try action()
            return true
        } catch {
            fputs("[cua-sky-bridge] policy update failed: \(error)\n", stderr)
            viewModel?.actionMessage = "ポリシーの保存に失敗しました: \(error)"
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "アクセス制御設定の保存に失敗しました"
            alert.informativeText = "\(error)"
            alert.addButton(withTitle: "OK")
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
            return false
        }
    }

    @objc private func disconnectClientSessionFromMenu(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? MenuActionPayload,
              let sid = payload.sessionID
        else { return }
        Task { [weak self] in
            guard let self else { return }
            if !sid.hasPrefix("stdio-"), let server = self.httpServer, payload.transport == "http" {
                _ = await server.disconnectSession(sid)
            } else {
                _ = await MainActor.run {
                    self.performPolicyUpdate {
                        try AccessControlService.shared.requestSessionDisconnect(sessionID: sid)
                    }
                }
            }
            await self.syncClientStatusImmediately()
        }
    }

    @objc private func allowClientFromMenu(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? MenuActionPayload else { return }
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setClientRule(
                clientKey: payload.clientKey,
                transport: payload.transport,
                displayName: payload.displayName,
                remoteAddress: payload.remoteAddress,
                decision: .allow,
                note: "メニューから許可"
            )
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func readOnlyClientFromMenu(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? MenuActionPayload else { return }
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setClientRule(
                clientKey: payload.clientKey,
                transport: payload.transport,
                displayName: payload.displayName,
                remoteAddress: payload.remoteAddress,
                decision: .readOnly,
                note: "メニューから読み取り専用"
            )
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func blockClientFromMenu(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? MenuActionPayload else { return }
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setClientRule(
                clientKey: payload.clientKey,
                transport: payload.transport,
                displayName: payload.displayName,
                remoteAddress: payload.remoteAddress,
                decision: .deny,
                note: "メニューからブロック"
            )
        }) else { return }
        Task { [weak self] in
            if let server = self?.httpServer {
                _ = await server.disconnectClient(clientKey: payload.clientKey)
            }
            var targetSessionIDs = Set(
                ClientActivityRegistry.shared.listActiveClients()
                    .filter { $0.clientKey == payload.clientKey }
                    .map(\.id)
            )
            if let sid = payload.sessionID {
                targetSessionIDs.insert(sid)
            }
            for sid in targetSessionIDs {
                try? AccessControlService.shared.requestSessionDisconnect(sessionID: sid)
            }
            await self?.syncClientStatusImmediately()
        }
    }

    @objc private func removeClientRuleFromMenu(_ sender: NSMenuItem) {
        guard let payload = sender.representedObject as? MenuActionPayload else { return }
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.removeClientRule(clientKey: payload.clientKey)
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func setNormalModeFromMenu() {
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setGlobalExecutionMode(.normal)
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func setReadOnlyModeFromMenu() {
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setGlobalExecutionMode(.readOnly)
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func setPausedModeFromMenu() {
        guard performPolicyUpdate({
            _ = try AccessControlService.shared.setGlobalExecutionMode(.paused)
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func toggleApprovalModeFromMenu() {
        guard performPolicyUpdate({
            let current = AccessControlService.shared.currentState()
            let next: AccessMode = (current.accessMode == .approvalRequired) ? .allowByDefault : .approvalRequired
            let active = ClientActivityRegistry.shared.listActiveClients()
            _ = try AccessControlService.shared.setAccessMode(next, autoAllowClients: active)
        }) else { return }
        Task { [weak self] in await self?.syncClientStatusImmediately() }
    }

    @objc private func restoreStagedWindowsFromMenu() {
        Task { [weak self] in
            _ = await WorkspaceSessionService.shared.restoreAllStagedWindows()
            await self?.syncClientStatusImmediately()
        }
    }

    @objc private func startLaunchAgentFromMenu() {
        handoffToLaunchAgent()
    }

    /// スタンドアロン GUI から LaunchAgent 常駐版を起動（`--menubar` 付きの場合は引き渡し）
    func handoffToLaunchAgent() {
        guard let label = launchAgentLabel, !label.isEmpty,
              let plistPath = launchAgentPlistPath, !plistPath.isEmpty
        else {
            return
        }
        let parsed = LaunchAgentDiscovery.parsePlist(at: URL(fileURLWithPath: plistPath))
        let agent = parsed ?? DiscoveredHTTPBridgeAgent(
            label: label,
            plistPath: plistPath,
            host: httpHost,
            port: httpPort,
            usesMenubar: false
        )

        viewModel?.isRestarting = true
        viewModel?.actionMessage = "HTTPブリッジを起動しています..."

        if agent.usesMenubar {
            // 先にロックを解放し、LaunchAgent 側が単一メニューバー権限を掴めるようにする
            if lockFD >= 0 {
                Darwin.close(lockFD)
                lockFD = -1
            }

            Task.detached(priority: .userInitiated) { [weak self] in
                let launched = LaunchAgentDiscovery.bootstrapOrKickstart(agent: agent)
                let ready = launched ? MenuBarAppController.waitForAnotherInstanceReady(timeoutSeconds: 5.0) : false
                if launched && ready {
                    MenuBarAppController.postOpenSetupNotification()
                    await MainActor.run {
                        NSApp.terminate(nil)
                    }
                    return
                }

                let reacquiredFD = MenuBarAppController.tryAcquireGUILock()
                await MainActor.run {
                    guard let self else {
                        if let fd = reacquiredFD { Darwin.close(fd) }
                        NSApp.terminate(nil)
                        return
                    }
                    if let fd = reacquiredFD {
                        self.lockFD = fd
                        self.viewModel?.isRestarting = false
                        self.viewModel?.actionMessage = "HTTPブリッジの起動に失敗しました（plist 設定を確認してください）。"
                    } else {
                        NSApp.terminate(nil)
                    }
                }
            }
        } else {
            // ヘッドレス LaunchAgent は裏で起動し、GUI インスタンス自体は継続表示する
            Task.detached(priority: .userInitiated) { [weak self] in
                let launched = LaunchAgentDiscovery.bootstrapOrKickstart(agent: agent)
                var healthy = false
                if launched {
                    for _ in 0..<15 {
                        if await BridgeDiagnostics.probeHTTPHealth(host: agent.host, port: agent.port) {
                            healthy = true
                            break
                        }
                        try? await Task.sleep(for: .milliseconds(200))
                    }
                }
                await MainActor.run {
                    guard let self else { return }
                    self.lastObservedHTTPHealthy = healthy
                    self.viewModel?.isRestarting = false
                    if healthy {
                        self.viewModel?.actionMessage = "HTTPブリッジを起動しました（\(agent.host):\(agent.port)）。"
                        Task { await self.viewModel?.refresh(forceReloadVersion: false) }
                    } else {
                        self.viewModel?.actionMessage = "HTTPブリッジの起動に失敗しました（plist 設定を確認してください）。"
                    }
                }
            }
        }
    }

    @objc private func restartLaunchAgent() {
        guard let label = launchAgentLabel, !label.isEmpty else { return }
        let uid = getuid()
        Task.detached {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
            proc.arguments = ["kickstart", "-k", "gui/\(uid)/\(label)"]
            try? proc.run()
            proc.waitUntilExit()
        }
    }

    /// ユーザー操作による明示的な終了（LaunchAgent 管理下の場合は KeepAlive 再起動を防ぐため bootout する）
    @objc private func quitFromMenu() {
        let label = launchAgentLabel
        shutdownAndTerminate(unloadLaunchAgentLabel: label)
    }

    /// シグナル受信やメニューからの安全終了処理
    private func shutdownAndTerminate(unloadLaunchAgentLabel: String?) {
        if let server = httpServer {
            let uid = getuid()
            Task.detached(priority: .userInitiated) {
                await server.stop()
                if let label = unloadLaunchAgentLabel, !label.isEmpty {
                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
                    proc.arguments = ["bootout", "gui/\(uid)/\(label)"]
                    try? proc.run()
                    proc.waitUntilExit()
                }
                await MainActor.run {
                    NSApp.terminate(nil)
                }
            }
        } else {
            NSApp.terminate(nil)
        }
    }

    private func installSignalHandlers() {
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            source.setEventHandler { [weak self] in
                // シグナル終了時は launchd のライフサイクルと衝突しないよう bootout は行わない
                self?.shutdownAndTerminate(unloadLaunchAgentLabel: nil)
            }
            source.resume()
            signalSources.append(source)
        }
    }
}
