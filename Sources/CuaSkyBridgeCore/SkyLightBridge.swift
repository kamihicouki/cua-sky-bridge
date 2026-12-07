import ApplicationServices
import ColorSync
import CoreGraphics
import Foundation

/// SkyLight および ApplicationServices 非公開 SPI への安全なラッパー
/// 注意: Space を強制切替する関数（SLSManagedDisplaySetCurrentSpace 等）は非干渉原則に基づき一切ロード・呼び出ししない。
public final class SkyLightBridge: @unchecked Sendable {
    public static let shared = SkyLightBridge()

    private typealias MainConnectionFn = @convention(c) () -> Int32
    private typealias GetActiveSpaceFn = @convention(c) (Int32) -> UInt64
    private typealias CopyManagedDisplaySpacesFn = @convention(c) (Int32) -> Unmanaged<CFArray>?
    private typealias CopySpacesForWindowsFn = @convention(c) (Int32, Int32, CFArray) -> Unmanaged<CFArray>?
    private typealias CreateWithRemoteTokenFn = @convention(c) (CFData) -> Unmanaged<AXUIElement>?
    private typealias GetWindowFn = @convention(c) (AXUIElement, UnsafeMutablePointer<CGWindowID>) -> AXError

    private let slHandle: UnsafeMutableRawPointer?
    private let axHandle: UnsafeMutableRawPointer?

    private let fnMainConn: MainConnectionFn?
    private let fnGetActiveSpace: GetActiveSpaceFn?
    private let fnCopyManagedDisplaySpaces: CopyManagedDisplaySpacesFn?
    private let fnCopySpacesForWindows: CopySpacesForWindowsFn?
    private let fnCreateRemote: CreateWithRemoteTokenFn?
    private let fnGetWindow: GetWindowFn?

    private init() {
        self.slHandle = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY)
        self.axHandle = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY)

        if let sl = slHandle {
            fnMainConn = Self.loadSymbol(sl, "SLSMainConnectionID", as: MainConnectionFn.self)
            fnGetActiveSpace = Self.loadSymbol(sl, "SLSGetActiveSpace", as: GetActiveSpaceFn.self)
            fnCopyManagedDisplaySpaces = Self.loadSymbol(sl, "SLSCopyManagedDisplaySpaces", as: CopyManagedDisplaySpacesFn.self)
            fnCopySpacesForWindows = Self.loadSymbol(sl, "SLSCopySpacesForWindows", as: CopySpacesForWindowsFn.self)
        } else {
            fnMainConn = nil
            fnGetActiveSpace = nil
            fnCopyManagedDisplaySpaces = nil
            fnCopySpacesForWindows = nil
        }

        if let ax = axHandle {
            fnCreateRemote = Self.loadSymbol(ax, "_AXUIElementCreateWithRemoteToken", as: CreateWithRemoteTokenFn.self)
            fnGetWindow = Self.loadSymbol(ax, "_AXUIElementGetWindow", as: GetWindowFn.self)
        } else {
            fnCreateRemote = nil
            fnGetWindow = nil
        }
    }

    private static func loadSymbol<T>(_ handle: UnsafeMutableRawPointer, _ name: String, as type: T.Type) -> T? {
        guard let sym = dlsym(handle, name) else { return nil }
        return unsafeBitCast(sym, to: type)
    }

    /// 非公開 AX RemoteToken 機能が利用可能か
    public var supportsRemoteToken: Bool {
        fnCreateRemote != nil && fnGetWindow != nil
    }

    /// SkyLight の Space 列挙機能が利用可能か
    public var supportsSpaceEnumeration: Bool {
        fnMainConn != nil && fnCopyManagedDisplaySpaces != nil
    }

    /// 20 バイトの macOS AXUIElement RemoteToken バイナリを生成する
    /// レイアウト: [0..<4]: pid (Int32 LE), [4..<8]: 0 (Int32), [8..<12]: 0x636f636f ("coco" LE), [12..<20]: elementID (UInt64 LE)
    public static func makeRemoteToken(pid: Int32, elementID: UInt64) -> Data {
        var data = Data(count: 20)
        var pidLE = pid.littleEndian
        var zeroLE = Int32(0).littleEndian
        var magicLE = Int32(0x636f636f).littleEndian
        var elemLE = elementID.littleEndian

        withUnsafeBytes(of: &pidLE) { data.replaceSubrange(0..<4, with: $0) }
        withUnsafeBytes(of: &zeroLE) { data.replaceSubrange(4..<8, with: $0) }
        withUnsafeBytes(of: &magicLE) { data.replaceSubrange(8..<12, with: $0) }
        withUnsafeBytes(of: &elemLE) { data.replaceSubrange(12..<20, with: $0) }
        return data
    }

    /// RemoteToken から AXUIElement を生成する
    public func createAXElementWithRemoteToken(pid: Int32, elementID: UInt64) -> AXUIElement? {
        guard let fnCreateRemote else { return nil }
        let token = Self.makeRemoteToken(pid: pid, elementID: elementID)
        return fnCreateRemote(token as CFData)?.takeRetainedValue()
    }

    /// AXUIElement が属する CGWindowID を取得する
    public func windowID(for element: AXUIElement) -> CGWindowID? {
        guard let fnGetWindow else { return nil }
        var wid: CGWindowID = 0
        let err = fnGetWindow(element, &wid)
        guard err == .success, wid != 0 else { return nil }
        return wid
    }

    /// 現在のアクティブ Space ID を返す
    public func activeSpaceID() -> UInt64? {
        guard let fnMainConn, let fnGetActiveSpace else { return nil }
        let cid = fnMainConn()
        let space = fnGetActiveSpace(cid)
        return space == 0 ? nil : space
    }

    /// ディスプレイごとの Space 情報を返す
    public struct ManagedDisplaySpaceInfo: Sendable, Equatable {
        public let displayIdentifier: String
        public let currentSpaceID: UInt64?
        public let spaceIDs: [UInt64]

        public init(displayIdentifier: String, currentSpaceID: UInt64?, spaceIDs: [UInt64]) {
            self.displayIdentifier = displayIdentifier
            self.currentSpaceID = currentSpaceID
            self.spaceIDs = spaceIDs
        }
    }

    public func copyManagedDisplaySpaces() -> [ManagedDisplaySpaceInfo] {
        guard let fnMainConn, let fnCopyManagedDisplaySpaces else { return [] }
        let cid = fnMainConn()
        guard let raw = fnCopyManagedDisplaySpaces(cid)?.takeRetainedValue() as? [[String: Any]] else {
            return []
        }
        var results: [ManagedDisplaySpaceInfo] = []
        for entry in raw {
            let ident = (entry["Display Identifier"] as? String) ?? "unknown"
            let curDict = entry["Current Space"] as? [String: Any]
            let curID = (curDict?["ManagedSpaceID"] as? NSNumber)?.uint64Value
            let spacesArr = entry["Spaces"] as? [[String: Any]] ?? []
            var spaceIDs: [UInt64] = []
            for sp in spacesArr {
                if let sid = (sp["ManagedSpaceID"] as? NSNumber)?.uint64Value {
                    spaceIDs.append(sid)
                }
            }
            if let curID, !spaceIDs.contains(curID) {
                spaceIDs.append(curID)
            }
            results.append(ManagedDisplaySpaceInfo(
                displayIdentifier: ident,
                currentSpaceID: curID,
                spaceIDs: spaceIDs
            ))
        }
        return results
    }

    /// 指定 CGWindowID 配列に紐づく Space ID 集合を返す（全 Space 対象マスク 0x7）
    public func spaceIDs(forWindowID windowID: CGWindowID) -> [UInt64] {
        guard let fnMainConn, let fnCopySpacesForWindows else { return [] }
        let cid = fnMainConn()
        let arr = [NSNumber(value: windowID)] as CFArray
        guard let spaces = fnCopySpacesForWindows(cid, 0x7, arr)?.takeRetainedValue() as? [NSNumber] else {
            return []
        }
        return spaces.map(\.uint64Value)
    }

    /// CGDirectDisplayID に対応するディスプレイ UUID 文字列を返す
    public func displayUUIDString(for displayID: CGDirectDisplayID) -> String? {
        guard let uuid = CGDisplayCreateUUIDFromDisplayID(displayID)?.takeRetainedValue(),
              let str = CFUUIDCreateString(nil, uuid) else {
            return nil
        }
        return str as String
    }
}
