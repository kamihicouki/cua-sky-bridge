import CoreGraphics
import Foundation

/// ディスプレイ座標・スケール・Space 情報
public struct DisplayDescriptor: Sendable, Equatable {
    public let displayID: UInt32
    public let isMain: Bool
    public let isVirtual: Bool
    public let x: Double
    public let y: Double
    public let width: Double
    public let height: Double
    public let scaleFactor: Double
    public let currentSpaceID: UInt64?
    public let spaceIDs: [UInt64]

    public init(
        displayID: UInt32,
        isMain: Bool,
        isVirtual: Bool,
        x: Double,
        y: Double,
        width: Double,
        height: Double,
        scaleFactor: Double,
        currentSpaceID: UInt64?,
        spaceIDs: [UInt64]
    ) {
        self.displayID = displayID
        self.isMain = isMain
        self.isVirtual = isVirtual
        self.x = x
        self.y = y
        self.width = width
        self.height = height
        self.scaleFactor = scaleFactor
        self.currentSpaceID = currentSpaceID
        self.spaceIDs = spaceIDs
    }

    public func toJSON() -> JSONValue {
        .object([
            "display_id": .int(Int64(displayID)),
            "is_main": .bool(isMain),
            "is_virtual": .bool(isVirtual),
            "bounds": .object([
                "x": .double(x),
                "y": .double(y),
                "width": .double(width),
                "height": .double(height),
            ]),
            "scale_factor": .double(scaleFactor),
            "current_space_id": currentSpaceID.map { .int(Int64($0)) } ?? .null,
            "space_ids": .array(spaceIDs.map { .int(Int64($0)) }),
        ])
    }
}

/// ウィンドウの推奨非干渉操作ルート
public enum RecommendedRoute: String, Sendable, Equatable {
    case cuaWindow = "cua_window"
    case cuaBrowserCDP = "cua_browser_cdp"
    case offspaceAX = "offspace_ax"
    case stageToAgentDisplay = "stage_to_agent_display"
}

/// ウィンドウ入力情報（トポロジ判定用）
public struct WindowCandidate: Sendable, Equatable {
    public let windowID: UInt32
    public let pid: Int
    public let appName: String
    public let title: String
    public let x: Double
    public let y: Double
    public let width: Double
    public let height: Double
    public let spaceIDs: [UInt64]
    public let onCurrentSpace: Bool?
    public let isOnScreen: Bool

    public init(
        windowID: UInt32,
        pid: Int,
        appName: String,
        title: String,
        x: Double,
        y: Double,
        width: Double,
        height: Double,
        spaceIDs: [UInt64],
        onCurrentSpace: Bool?,
        isOnScreen: Bool
    ) {
        self.windowID = windowID
        self.pid = pid
        self.appName = appName
        self.title = title
        self.x = x
        self.y = y
        self.width = width
        self.height = height
        self.spaceIDs = spaceIDs
        self.onCurrentSpace = onCurrentSpace
        self.isOnScreen = isOnScreen
    }
}

/// 全ディスプレイ・全 Space・ウィンドウ配置トポロジの統合サービス
public enum TopologyService {
    private static let cdpBrowserKeywords = [
        "google chrome",
        "chromium",
        "microsoft edge",
        "brave browser",
        "arc",
    ]

    /// ブラウザ（CDP バックグラウンド操作対応対象）かどうかを判定する
    public static func isCDPCompatibleBrowser(appName: String) -> Bool {
        let lower = appName.lowercased()
        return cdpBrowserKeywords.contains { lower.contains($0) }
    }

    /// ウィンドウの中心点または最大交差面積から所属ディスプレイ ID を決定する
    public static func assignDisplayID(
        windowBounds: CGRect,
        displays: [DisplayDescriptor]
    ) -> UInt32? {
        guard !displays.isEmpty else { return nil }
        let center = CGPoint(x: windowBounds.midX, y: windowBounds.midY)
        for d in displays {
            let rect = CGRect(x: d.x, y: d.y, width: d.width, height: d.height)
            if rect.contains(center) {
                return d.displayID
            }
        }
        var bestID: UInt32?
        var bestArea: Double = 0
        for d in displays {
            let rect = CGRect(x: d.x, y: d.y, width: d.width, height: d.height)
            let inter = windowBounds.intersection(rect)
            if !inter.isNull {
                let area = Double(inter.width * inter.height)
                if area > bestArea {
                    bestArea = area
                    bestID = d.displayID
                }
            }
        }
        if let bestID { return bestID }
        return displays.first(where: \.isMain)?.displayID ?? displays.first?.displayID
    }

    /// ウィンドウの所属ディスプレイと Space 状態から、非干渉の最短操作ルートを決定する
    public static func recommendRoute(
        window: WindowCandidate,
        assignedDisplay: DisplayDescriptor?,
        activeSpaceIDs: Set<UInt64>
    ) -> (onActiveSpace: Bool, route: RecommendedRoute) {
        let onActive: Bool
        if let explicit = window.onCurrentSpace {
            onActive = explicit
        } else if let dCur = assignedDisplay?.currentSpaceID, !window.spaceIDs.isEmpty {
            onActive = window.spaceIDs.contains(dCur)
        } else if !activeSpaceIDs.isEmpty && !window.spaceIDs.isEmpty {
            onActive = !activeSpaceIDs.isDisjoint(with: window.spaceIDs)
        } else {
            onActive = window.isOnScreen
        }

        if isCDPCompatibleBrowser(appName: window.appName) && !onActive {
            return (false, .cuaBrowserCDP)
        }
        if onActive {
            return (true, .cuaWindow)
        }
        if assignedDisplay?.isVirtual == true {
            return (true, .cuaWindow)
        }
        // 別 Space のネイティブウィンドウは RemoteToken AX または仮想ディスプレイ退避を推奨
        return (false, .offspaceAX)
    }

    /// 実機ディスプレイ一覧を収集する（virtualDisplayIDs で agent_display を識別）
    public static func collectDisplays(
        virtualDisplayIDs: Set<UInt32> = [],
        skyLight: SkyLightBridge = .shared
    ) -> [DisplayDescriptor] {
        var count: UInt32 = 0
        CGGetActiveDisplayList(0, nil, &count)
        let cap = max(Int(count), 16)
        var ids = [CGDirectDisplayID](repeating: 0, count: cap)
        var actualCount: UInt32 = 0
        guard CGGetActiveDisplayList(UInt32(cap), &ids, &actualCount) == .success else {
            return []
        }

        let mainID = CGMainDisplayID()
        let spaceInfos = skyLight.copyManagedDisplaySpaces()
        let globalActiveSpace = skyLight.activeSpaceID()

        var descriptors: [DisplayDescriptor] = []
        for i in 0..<Int(actualCount) {
            let did = ids[i]
            let bounds = CGDisplayBounds(did)
            let isMain = (did == mainID)
            var scale = 1.0
            if let mode = CGDisplayCopyDisplayMode(did), bounds.width > 0 {
                let ratio = Double(mode.pixelWidth) / Double(bounds.width)
                if ratio >= 1.0 {
                    scale = ratio
                }
            }

            // Display Identifier は Main または UUID 文字列のため、まずは Main とインデックスで突合する
            let matchedSpace: SkyLightBridge.ManagedDisplaySpaceInfo?
            if isMain {
                matchedSpace = spaceInfos.first(where: { $0.displayIdentifier == "Main" }) ?? spaceInfos.first
            } else {
                let nonMain = spaceInfos.filter { $0.displayIdentifier != "Main" }
                matchedSpace = i < spaceInfos.count ? (nonMain.first ?? spaceInfos[i]) : nonMain.first
            }

            let curSpace = matchedSpace?.currentSpaceID ?? (isMain ? globalActiveSpace : nil)
            let spIDs = matchedSpace?.spaceIDs ?? (curSpace.map { [$0] } ?? [])

            descriptors.append(DisplayDescriptor(
                displayID: did,
                isMain: isMain,
                isVirtual: virtualDisplayIDs.contains(did),
                x: Double(bounds.origin.x),
                y: Double(bounds.origin.y),
                width: Double(bounds.size.width),
                height: Double(bounds.size.height),
                scaleFactor: scale,
                currentSpaceID: curSpace,
                spaceIDs: spIDs
            ))
        }
        return descriptors
    }

    /// MCP ツール `cua_sky_topology` を実行する
    public static func execute(
        arguments: JSONValue,
        upstream: UpstreamCaller,
        skyLight: SkyLightBridge = .shared
    ) async -> JSONValue {
        let appFilter = arguments["app"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines)
        let includeOffSpace = arguments["include_off_space"]?.boolValue ?? true
        let session = arguments["session"]?.stringValue

        // 1. 仮想ディスプレイ一覧を上流から取得
        var virtualIDs: Set<UInt32> = []
        var agentDisplaysJSON: [JSONValue] = []
        if let adResp = try? await upstream.callTool(name: "agent_display", arguments: .object(["action": .string("list")])),
           let displaysArr = adResp["structuredContent"]?["displays"]?.arrayValue {
            agentDisplaysJSON = displaysArr
            for d in displaysArr {
                if let did = d["display_id"]?.intValue {
                    virtualIDs.insert(UInt32(did))
                }
            }
        }

        // 2. ディスプレイ＆Space トポロジ構築
        let displays = collectDisplays(virtualDisplayIDs: virtualIDs, skyLight: skyLight)
        let activeSpaces = Set(displays.compactMap(\.currentSpaceID))

        // 3. ウィンドウ一覧を上流 list_windows から取得
        var listArgs: [String: JSONValue] = [:]
        if let appFilter, !appFilter.isEmpty {
            listArgs["app"] = .string(appFilter)
        }
        if let session, !session.isEmpty {
            listArgs["session"] = .string(session)
        }

        var rawWindows: [JSONValue] = []
        if let lwResp = try? await upstream.callTool(name: "list_windows", arguments: .object(listArgs)),
           let wins = lwResp["structuredContent"]?["windows"]?.arrayValue {
            rawWindows = wins
        }

        var enrichedWindows: [JSONValue] = []
        var offSpaceCount = 0
        for w in rawWindows {
            guard let widInt = w["window_id"]?.intValue,
                  let pidInt = w["pid"]?.intValue else { continue }
            let appName = w["app_name"]?.stringValue ?? ""
            let title = w["title"]?.stringValue ?? ""
            let b = w["bounds"]
            let wx = b?["x"]?.doubleValue ?? 0
            let wy = b?["y"]?.doubleValue ?? 0
            let ww = b?["width"]?.doubleValue ?? 0
            let wh = b?["height"]?.doubleValue ?? 0
            let rect = CGRect(x: wx, y: wy, width: ww, height: wh)

            var spIDs = (w["space_ids"]?.arrayValue ?? []).compactMap { $0.int64Value.map(UInt64.init) }
            if spIDs.isEmpty {
                spIDs = skyLight.spaceIDs(forWindowID: CGWindowID(widInt))
            }

            let candidate = WindowCandidate(
                windowID: UInt32(widInt),
                pid: pidInt,
                appName: appName,
                title: title,
                x: wx,
                y: wy,
                width: ww,
                height: wh,
                spaceIDs: spIDs,
                onCurrentSpace: w["on_current_space"]?.boolValue,
                isOnScreen: w["is_on_screen"]?.boolValue ?? false
            )

            let assignedID = assignDisplayID(windowBounds: rect, displays: displays)
            let assignedDisplay = displays.first { $0.displayID == assignedID }
            let (onActive, route) = recommendRoute(
                window: candidate,
                assignedDisplay: assignedDisplay,
                activeSpaceIDs: activeSpaces
            )

            if !onActive {
                offSpaceCount += 1
                if !includeOffSpace { continue }
            }

            enrichedWindows.append(.object([
                "window_id": .int(Int64(widInt)),
                "pid": .int(Int64(pidInt)),
                "app_name": .string(appName),
                "title": .string(title),
                "display_id": assignedID.map { .int(Int64($0)) } ?? .null,
                "bounds": .object([
                    "x": .double(wx),
                    "y": .double(wy),
                    "width": .double(ww),
                    "height": .double(wh),
                ]),
                "space_ids": .array(spIDs.map { .int(Int64($0)) }),
                "on_active_space": .bool(onActive),
                "is_on_screen": .bool(candidate.isOnScreen),
                "recommended_route": .string(route.rawValue),
            ]))
        }

        let payload: JSONValue = .object([
            "displays": .array(displays.map { $0.toJSON() }),
            "agent_displays": .array(agentDisplaysJSON),
            "active_space_ids": .array(activeSpaces.sorted().map { .int(Int64($0)) }),
            "windows": .array(enrichedWindows),
            "summary": .object([
                "display_count": .int(Int64(displays.count)),
                "virtual_display_count": .int(Int64(agentDisplaysJSON.count)),
                "window_count": .int(Int64(enrichedWindows.count)),
                "off_space_window_count": .int(Int64(offSpaceCount)),
            ]),
        ])

        let summaryText = "Displays: \(displays.count) (virtual: \(agentDisplaysJSON.count)), Windows: \(enrichedWindows.count) (off-Space: \(offSpaceCount))."
        return JSONRPC.toolResult(text: summaryText, structuredContent: payload)
    }
}

/// 上流ツール呼び出しの抽象インターフェース（実機プロセスとテストモックで共通化）
public protocol UpstreamCaller: Sendable {
    func callTool(name: String, arguments: JSONValue) async throws -> JSONValue
}
