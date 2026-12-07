import CoreGraphics
import Testing
@testable import CuaSkyBridgeCore

@Suite("トポロジ判定・非干渉ルーティングテスト")
struct TopologyRoutingTests {
    private let mainDisplay = DisplayDescriptor(
        displayID: 1,
        isMain: true,
        isVirtual: false,
        x: 0, y: 0, width: 1920, height: 1200,
        scaleFactor: 2.0,
        currentSpaceID: 5,
        spaceIDs: [5, 7]
    )

    private let subDisplay = DisplayDescriptor(
        displayID: 2,
        isMain: false,
        isVirtual: false,
        x: 1920, y: 0, width: 2560, height: 1440,
        scaleFactor: 2.0,
        currentSpaceID: 9,
        spaceIDs: [9, 11]
    )

    private let virtualDisplay = DisplayDescriptor(
        displayID: 99,
        isMain: false,
        isVirtual: true,
        x: 4480, y: 0, width: 1920, height: 1080,
        scaleFactor: 1.0,
        currentSpaceID: 15,
        spaceIDs: [15]
    )

    @Test("サブディスプレイ上のウィンドウが正しく第2ディスプレイに割り当てられる")
    func assignSubDisplay() {
        let rect = CGRect(x: 2100, y: 120, width: 1000, height: 800)
        let assigned = TopologyService.assignDisplayID(
            windowBounds: rect,
            displays: [mainDisplay, subDisplay, virtualDisplay]
        )
        #expect(assigned == 2)
    }

    @Test("別SpaceのChromeはcua_browser_cdpルートになる")
    func offSpaceChromeUsesCDP() {
        let win = WindowCandidate(
            windowID: 201,
            pid: 500,
            appName: "Google Chrome",
            title: "Docs",
            x: 100, y: 100, width: 1200, height: 800,
            spaceIDs: [7],
            onCurrentSpace: false,
            isOnScreen: false
        )
        let (onActive, route) = TopologyService.recommendRoute(
            window: win,
            assignedDisplay: mainDisplay,
            activeSpaceIDs: [5, 9, 15]
        )
        #expect(onActive == false)
        #expect(route == .cuaBrowserCDP)
    }

    @Test("別Spaceのネイティブアプリはoffspace_axルートになる")
    func offSpaceNativeUsesOffspaceAX() {
        let win = WindowCandidate(
            windowID: 202,
            pid: 600,
            appName: "Notes",
            title: "メモ",
            x: 100, y: 100, width: 800, height: 600,
            spaceIDs: [11],
            onCurrentSpace: false,
            isOnScreen: false
        )
        let (onActive, route) = TopologyService.recommendRoute(
            window: win,
            assignedDisplay: subDisplay,
            activeSpaceIDs: [5, 9, 15]
        )
        #expect(onActive == false)
        #expect(route == .offspaceAX)
    }

    @Test("別ディスプレイでもアクティブSpace上のウィンドウはcua_windowルートになる")
    func activeSpaceOnSubDisplayUsesCuaWindow() {
        let win = WindowCandidate(
            windowID: 203,
            pid: 700,
            appName: "Finder",
            title: "Downloads",
            x: 2000, y: 100, width: 800, height: 600,
            spaceIDs: [9],
            onCurrentSpace: true,
            isOnScreen: true
        )
        let (onActive, route) = TopologyService.recommendRoute(
            window: win,
            assignedDisplay: subDisplay,
            activeSpaceIDs: [5, 9, 15]
        )
        #expect(onActive == true)
        #expect(route == .cuaWindow)
    }

    @Test("仮想ディスプレイ上の非アクティブSpaceウィンドウはoffspace_axとして扱われる")
    func inactiveSpaceOnVirtualDisplayPreservesOffSpace() {
        let win = WindowCandidate(
            windowID: 204,
            pid: 800,
            appName: "TextEdit",
            title: "メモ",
            x: 4520, y: 40, width: 800, height: 600,
            spaceIDs: [99],
            onCurrentSpace: false,
            isOnScreen: false
        )
        let (onActive, route) = TopologyService.recommendRoute(
            window: win,
            assignedDisplay: virtualDisplay,
            activeSpaceIDs: [5, 9, 15]
        )
        #expect(onActive == false)
        #expect(route == .offspaceAX)
    }

    @Test("複数サブディスプレイとSpace情報がUUIDで重複なく対応付けられる")
    func uuidMatchingSeparatesMultipleSubDisplays() {
        let spaces = [
            SkyLightBridge.ManagedDisplaySpaceInfo(displayIdentifier: "UUID-MAIN", currentSpaceID: 5, spaceIDs: [5]),
            SkyLightBridge.ManagedDisplaySpaceInfo(displayIdentifier: "UUID-SUB-1", currentSpaceID: 11, spaceIDs: [11, 12]),
            SkyLightBridge.ManagedDisplaySpaceInfo(displayIdentifier: "UUID-SUB-2", currentSpaceID: 21, spaceIDs: [21, 22]),
        ]
        var used: Set<Int> = []
        let mMain = TopologyService.matchSpaceInfo(isMain: true, displayUUID: "uuid-main", spaceInfos: spaces, usedIndices: &used)
        let mSub1 = TopologyService.matchSpaceInfo(isMain: false, displayUUID: "UUID-SUB-1", spaceInfos: spaces, usedIndices: &used)
        let mSub2 = TopologyService.matchSpaceInfo(isMain: false, displayUUID: "UUID-SUB-2", spaceInfos: spaces, usedIndices: &used)

        #expect(mMain?.currentSpaceID == 5)
        #expect(mSub1?.currentSpaceID == 11)
        #expect(mSub2?.currentSpaceID == 21)
    }
}
