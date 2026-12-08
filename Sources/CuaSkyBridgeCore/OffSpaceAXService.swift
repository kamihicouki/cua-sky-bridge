@preconcurrency import ApplicationServices
import CoreGraphics
import Foundation

/// 別 Space のネイティブウィンドウを Space 切替ゼロで検査・操作する AX サービス
public actor OffSpaceAXService {
    public static let shared = OffSpaceAXService()
    private struct SnapshotEntry: Sendable {
        let element: AXUIElement
        let role: String
        let label: String
    }

    private struct WindowSnapshot: Sendable {
        let pid: Int32
        let windowID: CGWindowID
        let elements: [SnapshotEntry]
    }

    private var windowElementIDCache: [String: UInt64] = [:]
    private var snapshots: [String: WindowSnapshot] = [:]
    private var snapshotOrder: [String] = []
    private var nextSnapshotCounter: UInt64 = 1

    public init() {}

    public func execute(
        arguments: JSONValue,
        upstream: UpstreamCaller,
        skyLight: SkyLightBridge = .shared,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)? = nil
    ) async -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        guard AXIsProcessTrusted() else {
            return JSONRPC.toolResult(
                text: "Accessibility permission is not granted to CuaSkyBridge. Grant Accessibility to CuaSkyBridge.app in System Settings > Privacy & Security > Accessibility. For browsers (Chrome/Edge/Brave), you can still use cua-driver's get_browser_state without this permission, or use cua_sky_workspace to stage windows onto a virtual display.",
                structuredContent: .object([
                    "code": .string("bridge_accessibility_permission_required"),
                    "next_call": .object([
                        "tool": .string("cua_sky_workspace"),
                        "arguments": .object(["action": .string("status")]),
                    ]),
                ]),
                isError: true
            )
        }

        guard let action = arguments["action"]?.stringValue?.lowercased() else {
            return JSONRPC.toolResult(
                text: "Missing required 'action' ('inspect', 'perform', or 'set_value').",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }

        guard let pidInt = arguments["pid"]?.intValue,
              let pid = Int32(exactly: pidInt), pid > 0,
              let widInt = arguments["window_id"]?.intValue,
              let widRaw = UInt32(exactly: widInt), widRaw > 0 else {
            return JSONRPC.toolResult(
                text: "Missing or invalid 'pid' and 'window_id'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
        let windowID = CGWindowID(widRaw)

        switch action {
        case "inspect":
            return await handleInspect(
                pid: pid,
                windowID: windowID,
                arguments: arguments,
                upstream: upstream,
                skyLight: skyLight,
                isAborted: isAborted
            )
        case "perform":
            return handlePerform(
                pid: pid,
                windowID: windowID,
                arguments: arguments,
                skyLight: skyLight,
                isAborted: isAborted
            )
        case "set_value":
            return handleSetValue(
                pid: pid,
                windowID: windowID,
                arguments: arguments,
                skyLight: skyLight,
                isAborted: isAborted
            )
        default:
            return JSONRPC.toolResult(
                text: "Unsupported action '\(action)'. Use 'inspect', 'perform', or 'set_value'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
    }

    // MARK: - Actions

    private func handleInspect(
        pid: Int32,
        windowID: CGWindowID,
        arguments: JSONValue,
        upstream: UpstreamCaller,
        skyLight: SkyLightBridge,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) async -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let maxDepth = min(max(arguments["max_depth"]?.intValue ?? 12, 1), 25)
        let maxElements = min(max(arguments["max_elements"]?.intValue ?? 200, 1), 1000)
        let maxScanID = UInt64(min(max(arguments["max_scan_id"]?.intValue ?? 2048, 64), 8192))
        let query = arguments["query"]?.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines)
        let includeScreenshot = arguments["include_window_screenshot"]?.boolValue ?? false

        guard let (windowElem, resolutionSource) = resolveWindowElement(
            pid: pid,
            windowID: windowID,
            maxScanID: maxScanID,
            skyLight: skyLight
        ) else {
            return JSONRPC.toolResult(
                text: "Could not resolve AXUIElement for off-Space window_id=\(windowID) (pid=\(pid)). The window may be minimized, hidden (Cmd+H), or belong to an app that blocks background AX trees. Consider cua_sky_workspace stage_window or get_browser_state for browsers.",
                structuredContent: .object([
                    "code": .string("offspace_ax_unresolved"),
                    "pid": .int(Int64(pid)),
                    "window_id": .int(Int64(windowID)),
                ]),
                isError: true
            )
        }

        var collected: [SnapshotEntry] = []
        var lines: [String] = []
        let queryTerms = query?
            .split(separator: "|")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty } ?? []

        walkTree(
            element: windowElem,
            depth: 0,
            maxDepth: maxDepth,
            maxElements: maxElements,
            queryTerms: queryTerms,
            entries: &collected,
            lines: &lines
        )

        let snapID = String(format: "ax%08llx", nextSnapshotCounter)
        nextSnapshotCounter += 1
        storeSnapshot(id: snapID, snapshot: WindowSnapshot(pid: pid, windowID: windowID, elements: collected))

        var extraContent: [JSONValue] = []
        if includeScreenshot {
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            let gwResp: JSONValue?
            do {
                gwResp = try await upstream.callTool(
                    name: "get_window_state",
                    arguments: .object([
                        "pid": .int(Int64(pid)),
                        "window_id": .int(Int64(windowID)),
                        "include_accessibility_tree": .bool(false),
                    ])
                )
            } catch let err as UpstreamError {
                if let abort = err.toAbort(using: isAborted) {
                    return abort.toToolResult()
                }
                gwResp = nil
            } catch {
                gwResp = nil
            }
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            if let gwResp, let contentArr = gwResp["content"]?.arrayValue {
                for item in contentArr where item["type"]?.stringValue == "image" {
                    extraContent.append(item)
                }
            }
        }

        let markdown = lines.isEmpty
            ? "(no matching AX elements found)"
            : lines.joined(separator: "\n")

        let header = "snapshot_id=\(snapID) pid=\(pid) window_id=\(windowID) resolution=\(resolutionSource) elements=\(collected.count)"
        let payload: JSONValue = .object([
            "snapshot_id": .string(snapID),
            "pid": .int(Int64(pid)),
            "window_id": .int(Int64(windowID)),
            "resolution": .string(resolutionSource),
            "element_count": .int(Int64(collected.count)),
            "tree_markdown": .string(markdown),
        ])

        return JSONRPC.toolResult(
            text: "\(header)\n\n\(markdown)",
            structuredContent: payload,
            extraContent: extraContent
        )
    }

    private func handlePerform(
        pid: Int32,
        windowID: CGWindowID,
        arguments: JSONValue,
        skyLight: SkyLightBridge,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        guard let elementRef = arguments["element_token"]?.stringValue ?? arguments["element_id"]?.stringValue else {
            return JSONRPC.toolResult(
                text: "Missing 'element_token' (e.g. 'ax00000001:3') from inspect.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }

        let axAction = normalizeAXAction(arguments["ax_action"]?.stringValue ?? "AXPress")
        guard let targetElem = resolveTargetElement(ref: elementRef, expectedPID: pid, expectedWindowID: windowID) else {
            return JSONRPC.toolResult(
                text: "Unknown or stale element_token '\(elementRef)' for pid=\(pid), window_id=\(windowID). Run inspect again.",
                structuredContent: .object(["code": .string("stale_element_token")]),
                isError: true
            )
        }

        // 誤操作防止: 実行直前に対象要素が指定 window_id に属することを厳密検証する
        if let actualWID = resolveOwningWindowID(for: targetElem, skyLight: skyLight), actualWID != windowID {
            return JSONRPC.toolResult(
                text: "Safety refusal: element belongs to window_id=\(actualWID), not requested window_id=\(windowID).",
                structuredContent: .object([
                    "code": .string("window_scope_mismatch"),
                    "expected_window_id": .int(Int64(windowID)),
                    "actual_window_id": .int(Int64(actualWID)),
                ]),
                isError: true
            )
        }

        // AX 副作用実行直前に緊急停止・切断・ブロックを再確認する（Actor 待ち中に状態変化した場合も実行させない）
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let err = AXUIElementPerformAction(targetElem, axAction as CFString)
        let observedValue = stringAttribute(targetElem, kAXValueAttribute)
        let ok = (err == .success)

        return JSONRPC.toolResult(
            text: ok
                ? "Performed \(axAction) on \(elementRef) (window_id=\(windowID))."
                : "AXUIElementPerformAction(\(axAction)) failed with AXError \(err.rawValue).",
            structuredContent: .object([
                "ok": .bool(ok),
                "ax_action": .string(axAction),
                "ax_error": .int(Int64(err.rawValue)),
                "observed_value": observedValue.map { .string($0) } ?? .null,
            ]),
            isError: !ok
        )
    }

    private func handleSetValue(
        pid: Int32,
        windowID: CGWindowID,
        arguments: JSONValue,
        skyLight: SkyLightBridge,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)?
    ) -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        guard let elementRef = arguments["element_token"]?.stringValue ?? arguments["element_id"]?.stringValue,
              let newValue = arguments["value"]?.stringValue else {
            return JSONRPC.toolResult(
                text: "Missing 'element_token' or 'value'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }

        guard let targetElem = resolveTargetElement(ref: elementRef, expectedPID: pid, expectedWindowID: windowID) else {
            return JSONRPC.toolResult(
                text: "Unknown or stale element_token '\(elementRef)'. Run inspect again.",
                structuredContent: .object(["code": .string("stale_element_token")]),
                isError: true
            )
        }

        if let actualWID = resolveOwningWindowID(for: targetElem, skyLight: skyLight), actualWID != windowID {
            return JSONRPC.toolResult(
                text: "Safety refusal: element belongs to window_id=\(actualWID), not requested window_id=\(windowID).",
                structuredContent: .object([
                    "code": .string("window_scope_mismatch"),
                    "expected_window_id": .int(Int64(windowID)),
                    "actual_window_id": .int(Int64(actualWID)),
                ]),
                isError: true
            )
        }

        // AX 値設定直前に緊急停止・切断・ブロックを再確認する
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let err = AXUIElementSetAttributeValue(targetElem, kAXValueAttribute as CFString, newValue as CFTypeRef)
        let observed = stringAttribute(targetElem, kAXValueAttribute)
        let verified = (err == .success && observed == newValue)

        return JSONRPC.toolResult(
            text: err == .success
                ? "set_value on \(elementRef): verified=\(verified), observed=\(observed ?? "null")."
                : "AXUIElementSetAttributeValue failed with AXError \(err.rawValue).",
            structuredContent: .object([
                "ok": .bool(err == .success),
                "verified": .bool(verified),
                "ax_error": .int(Int64(err.rawValue)),
                "observed_value": observed.map { .string($0) } ?? .null,
            ]),
            isError: err != .success
        )
    }

    // MARK: - Window / Element Resolution

    /// 別 Space のウィンドウも含めて位置・サイズを復元する（AXWindows + RemoteToken フォールバック共有）
    public func setWindowFrame(
        pid: Int32,
        windowID: CGWindowID,
        x: Double,
        y: Double,
        width: Double,
        height: Double,
        maxScanID: UInt64 = 1600,
        skyLight: SkyLightBridge = .shared
    ) -> Bool {
        guard let (targetWin, _) = resolveWindowElement(
            pid: pid,
            windowID: windowID,
            maxScanID: maxScanID,
            skyLight: skyLight
        ) else {
            return false
        }

        var pt = CGPoint(x: x, y: y)
        var sz = CGSize(width: width, height: height)
        guard let posVal = AXValueCreate(.cgPoint, &pt),
              AXUIElementSetAttributeValue(targetWin, kAXPositionAttribute as CFString, posVal) == .success
        else {
            return false
        }
        guard let sizeVal = AXValueCreate(.cgSize, &sz),
              AXUIElementSetAttributeValue(targetWin, kAXSizeAttribute as CFString, sizeVal) == .success
        else {
            return false
        }
        return true
    }

    private func cacheKey(pid: Int32, windowID: CGWindowID) -> String {
        "\(pid):\(windowID)"
    }

    private func resolveWindowElement(
        pid: Int32,
        windowID: CGWindowID,
        maxScanID: UInt64,
        skyLight: SkyLightBridge
    ) -> (AXUIElement, String)? {
        // 1. 通常の AXWindows（同一 Space や一部マルチディスプレイで取れる場合）
        let appElem = AXUIElementCreateApplication(pid)
        var windowsRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(appElem, kAXWindowsAttribute as CFString, &windowsRef) == .success,
           let axWindows = windowsRef as? [AXUIElement] {
            for win in axWindows {
                if skyLight.windowID(for: win) == windowID {
                    return (win, "ax_windows")
                }
            }
        }

        // 2. キャッシュ済み RemoteToken elementID を確認
        let key = cacheKey(pid: pid, windowID: windowID)
        if let cachedID = windowElementIDCache[key],
           let elem = skyLight.createAXElementWithRemoteToken(pid: pid, elementID: cachedID),
           let resolved = promoteToMatchingWindow(elem, expectedWindowID: windowID, skyLight: skyLight) {
            return (resolved, "remote_token_cache")
        }

        // 3. RemoteToken ID を走査して対象 CGWindowID と厳密一致するウィンドウを探す（800ms 上限）
        guard skyLight.supportsRemoteToken else { return nil }
        let deadline = Date().addingTimeInterval(0.8)
        for eid in 1...maxScanID {
            if eid % 64 == 0, Date() > deadline {
                break
            }
            guard let candidate = skyLight.createAXElementWithRemoteToken(pid: pid, elementID: eid),
                  let wid = skyLight.windowID(for: candidate),
                  wid == windowID else {
                continue
            }
            if let windowElem = promoteToMatchingWindow(candidate, expectedWindowID: windowID, skyLight: skyLight) {
                windowElementIDCache[key] = eid
                return (windowElem, "remote_token_scan(\(eid))")
            }
        }
        return nil
    }

    private func promoteToMatchingWindow(
        _ element: AXUIElement,
        expectedWindowID: CGWindowID,
        skyLight: SkyLightBridge
    ) -> AXUIElement? {
        if stringAttribute(element, kAXRoleAttribute) == kAXWindowRole,
           skyLight.windowID(for: element) == expectedWindowID {
            return element
        }
        var winRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXWindowAttribute as CFString, &winRef) == .success,
           let winRef,
           CFGetTypeID(winRef) == AXUIElementGetTypeID() {
            let winElem = winRef as! AXUIElement
            if skyLight.windowID(for: winElem) == expectedWindowID {
                return winElem
            }
        }
        if skyLight.windowID(for: element) == expectedWindowID {
            return element
        }
        return nil
    }

    private func resolveOwningWindowID(for element: AXUIElement, skyLight: SkyLightBridge) -> CGWindowID? {
        if let direct = skyLight.windowID(for: element) {
            return direct
        }
        var winRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXWindowAttribute as CFString, &winRef) == .success,
           let winRef,
           CFGetTypeID(winRef) == AXUIElementGetTypeID() {
            return skyLight.windowID(for: winRef as! AXUIElement)
        }
        return nil
    }

    private func storeSnapshot(id: String, snapshot: WindowSnapshot) {
        snapshots[id] = snapshot
        snapshotOrder.append(id)
        if snapshotOrder.count > 24 {
            let evicted = snapshotOrder.removeFirst()
            snapshots.removeValue(forKey: evicted)
        }
    }

    private func resolveTargetElement(ref: String, expectedPID: Int32, expectedWindowID: CGWindowID) -> AXUIElement? {
        let parts = ref.split(separator: ":", maxSplits: 1)
        guard parts.count == 2,
              let snap = snapshots[String(parts[0])],
              snap.pid == expectedPID,
              snap.windowID == expectedWindowID,
              let index = Int(parts[1]),
              index >= 0, index < snap.elements.count else {
            return nil
        }
        return snap.elements[index].element
    }

    private func normalizeAXAction(_ raw: String) -> String {
        switch raw.lowercased() {
        case "press", "axpress": return kAXPressAction
        case "confirm", "axconfirm": return kAXConfirmAction
        case "cancel", "axcancel": return kAXCancelAction
        case "show_menu", "axshowmenu": return kAXShowMenuAction
        case "pick", "axpick": return kAXPickAction
        case "raise", "axraise": return kAXRaiseAction
        default: return raw
        }
    }

    // MARK: - AX Tree Traversal

    private func walkTree(
        element: AXUIElement,
        depth: Int,
        maxDepth: Int,
        maxElements: Int,
        queryTerms: [String],
        entries: inout [SnapshotEntry],
        lines: inout [String]
    ) {
        guard depth <= maxDepth, entries.count < maxElements else { return }

        let role = stringAttribute(element, kAXRoleAttribute) ?? "AXUnknown"
        let title = stringAttribute(element, kAXTitleAttribute)
        let desc = stringAttribute(element, kAXDescriptionAttribute)
        let value = stringAttribute(element, kAXValueAttribute)
        let label = [title, desc].compactMap { $0 }.first(where: { !$0.isEmpty }) ?? ""
        let actions = copyActions(element)

        let combined = "\(role) \(label) \(value ?? "")".lowercased()
        let matches = queryTerms.isEmpty || queryTerms.contains { combined.contains($0) }

        if matches {
            let idx = entries.count
            entries.append(SnapshotEntry(element: element, role: role, label: label))
            let indent = String(repeating: "  ", count: min(depth, 10))
            var descParts = ["[\(idx)] \(role)"]
            if !label.isEmpty {
                descParts.append("\"\(truncate(label, limit: 80))\"")
            }
            if let value, !value.isEmpty {
                descParts.append("value=\"\(truncate(value, limit: 80))\"")
            }
            if !actions.isEmpty {
                descParts.append("actions=[\(actions.joined(separator: ","))]")
            }
            lines.append("\(indent)\(descParts.joined(separator: " "))")
        }

        guard depth < maxDepth, entries.count < maxElements else { return }
        var childrenRef: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenRef) == .success,
           let children = childrenRef as? [AXUIElement] {
            for child in children {
                if entries.count >= maxElements { break }
                walkTree(
                    element: child,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    maxElements: maxElements,
                    queryTerms: queryTerms,
                    entries: &entries,
                    lines: &lines
                )
            }
        }
    }

    private func stringAttribute(_ element: AXUIElement, _ attr: String) -> String? {
        var ref: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, attr as CFString, &ref) == .success,
              let ref else {
            return nil
        }
        if let s = ref as? String { return s }
        if let n = ref as? NSNumber { return n.stringValue }
        return nil
    }

    private func copyActions(_ element: AXUIElement) -> [String] {
        var arr: CFArray?
        guard AXUIElementCopyActionNames(element, &arr) == .success,
              let names = arr as? [String] else {
            return []
        }
        return names
    }

    private func truncate(_ s: String, limit: Int) -> String {
        let singleLine = s.replacingOccurrences(of: "\n", with: " ")
        if singleLine.count <= limit { return singleLine }
        return String(singleLine.prefix(limit)) + "…"
    }
}
