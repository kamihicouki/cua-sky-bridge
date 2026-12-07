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
    private let httpServer: HTTPBridgeServer?
    private let showWindowOnLaunch: Bool

    private var statusItem: NSStatusItem?
    private var setupWindow: NSWindow?
    private var viewModel: OnboardingViewModel?
    private var lockFD: Int32
    private var signalSources: [DispatchSourceSignal] = []

    init(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        launchAgentLabel: String? = nil,
        httpServer: HTTPBridgeServer? = nil,
        showWindowOnLaunch: Bool,
        lockFD: Int32
    ) {
        self.cuaBin = cuaBin
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.launchAgentLabel = launchAgentLabel
        self.httpServer = httpServer
        self.showWindowOnLaunch = showWindowOnLaunch
        self.lockFD = lockFD
        super.init()
    }

    /// 単一 GUI/メニューバーインスタンス用ロックを非ブロッキングで1回だけ取得する
    static func tryAcquireGUILock() -> Int32? {
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".cache/cua-sky-bridge", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let lockPath = dir.appendingPathComponent("menubar.lock").path
        let fd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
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
        return fd
    }

    /// 既存メニューバー常駐側へ設定ウィンドウ表示通知を送る
    static func postOpenSetupNotification() {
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

        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(handleOpenSetupNotification),
            name: .cuaSkyOpenSetup,
            object: nil
        )

        if showWindowOnLaunch {
            openSetupWindow()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openSetupWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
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

    func menuWillOpen(_ menu: NSMenu) {
        rebuildMenu(menu)
        Task { [weak self] in
            guard let self else { return }
            let snap = await BridgeDiagnostics.collect(
                cuaBin: cuaBin,
                httpHost: httpHost,
                httpPort: httpPort,
                inProcessHTTPHealthy: httpServer != nil ? true : nil
            )
            self.applySnapshotToStatusTooltip(snap)
        }
    }

    private func applySnapshotToStatusTooltip(_ snap: BridgeStatusSnapshot) {
        let httpPart = snap.httpHealthy ? "HTTP稼働中 (:\(httpPort))" : "ローカル待機"
        let axPart = snap.bridgeAXTrusted ? "AX:OK" : "AX:未許可"
        let scrPart = snap.bridgeScreenRecording ? "画面収録:OK" : "画面収録:メインのみ"
        statusItem?.button?.toolTip = "CuaSkyBridge \(snap.bridgeVersion) — \(httpPart) / \(axPart) / \(scrPart)"
    }

    private func rebuildMenu(_ menu: NSMenu) {
        menu.removeAllItems()

        let axOK = AXIsProcessTrusted()
        let scrOK = CGPreflightScreenCaptureAccess()
        let cuaOK = FileManager.default.isExecutableFile(atPath: cuaBin)
        let displays = TopologyService.collectDisplays()
        let spaceID = SkyLightBridge.shared.activeSpaceID()

        let titleItem = NSMenuItem(
            title: httpServer != nil
                ? "● HTTPブリッジ稼働中 (\(httpHost):\(httpPort))"
                : "○ CuaSkyBridge（スタンドアロン表示）",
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

        let setupItem = NSMenuItem(
            title: "初期設定・権限ガイドを開く…",
            action: #selector(openSetupWindow),
            keyEquivalent: ","
        )
        setupItem.target = self
        menu.addItem(setupItem)

        if let label = launchAgentLabel, !label.isEmpty {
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
                launchAgentLabel: launchAgentLabel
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
