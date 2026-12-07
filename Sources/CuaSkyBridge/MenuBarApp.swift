import AppKit
import CuaSkyBridgeCore
import Darwin
import Foundation
import SwiftUI

extension Notification.Name {
    static let cuaSkyOpenSetup = Notification.Name("io.github.kamihicouki.cua-sky-bridge.openSetup")
}

/// メニューバー常駐および初期設定ウィンドウを管理する AppKit コントローラ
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
    private var lockFD: Int32 = -1
    private var signalSources: [DispatchSourceSignal] = []

    init(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        launchAgentLabel: String? = nil,
        httpServer: HTTPBridgeServer? = nil,
        showWindowOnLaunch: Bool
    ) {
        self.cuaBin = cuaBin
        self.httpHost = httpHost
        self.httpPort = httpPort
        self.launchAgentLabel = launchAgentLabel
        self.httpServer = httpServer
        self.showWindowOnLaunch = showWindowOnLaunch
        super.init()
    }

    /// 単一 GUI/メニューバーインスタンス用ロックの取得を試みる（取得済みなら false）
    private static func tryAcquireGUILock() -> Int32? {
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

    /// 既存メニューバー常駐プロセスが稼働していれば通知を送ってウィンドウを開かせる
    static func notifyExistingGUIAndExitIfRunning() -> Bool {
        if let fd = tryAcquireGUILock() {
            // まだ誰も常駐していないのでロックを一旦解放し、自身が常駐ホストとして起動する
            var unlock = Darwin.flock()
            unlock.l_type = Int16(F_UNLCK)
            unlock.l_whence = Int16(SEEK_SET)
            unlock.l_start = 0
            unlock.l_len = 0
            _ = fcntl(fd, F_SETLK, &unlock)
            Darwin.close(fd)
            return false
        }

        DistributedNotificationCenter.default().postNotificationName(
            .cuaSkyOpenSetup,
            object: nil,
            userInfo: nil,
            deliverImmediately: true
        )
        return true
    }

    static func run(
        cuaBin: String,
        httpHost: String = "127.0.0.1",
        httpPort: UInt16 = 8766,
        launchAgentLabel: String? = nil,
        httpServer: HTTPBridgeServer? = nil,
        showWindowOnLaunch: Bool
    ) {
        if httpServer == nil, notifyExistingGUIAndExitIfRunning() {
            return
        }

        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let controller = MenuBarAppController(
            cuaBin: cuaBin,
            httpHost: httpHost,
            httpPort: httpPort,
            launchAgentLabel: launchAgentLabel,
            httpServer: httpServer,
            showWindowOnLaunch: showWindowOnLaunch
        )
        controller.lockFD = tryAcquireGUILock() ?? -1
        app.delegate = controller
        app.run()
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
        // メニューを開いたタイミングで最新スナップショットを取得してツールチップ等も同期する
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

        let quitTitle = httpServer != nil ? "HTTPブリッジを停止して終了" : "終了"
        let quitItem = NSMenuItem(title: quitTitle, action: #selector(quitApp), keyEquivalent: "q")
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

    @objc private func quitApp() {
        if let server = httpServer {
            Task {
                await server.stop()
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
                self?.quitApp()
            }
            source.resume()
            signalSources.append(source)
        }
    }
}
