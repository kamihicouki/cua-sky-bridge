import CoreGraphics
import Foundation
import ImageIO
@preconcurrency import ScreenCaptureKit
import UniformTypeIdentifiers

/// 任意スクリーン（メイン・サブ・仮想ディスプレイ）のキャプチャサービス
public enum DisplayCaptureService {
    public static func execute(
        arguments: JSONValue,
        upstream: UpstreamCaller,
        skyLight: SkyLightBridge = .shared,
        isAborted: (@Sendable () -> BridgeExecutionAbort?)? = nil,
        screenCaptureGrantedOverride: Bool? = nil
    ) async -> JSONValue {
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let format = (arguments["format"]?.stringValue ?? "jpeg").lowercased()
        guard format == "jpeg" || format == "png" else {
            return JSONRPC.toolResult(
                text: "Invalid format '\(format)'. Use 'jpeg' or 'png'.",
                structuredContent: .object(["code": .string("invalid_arguments")]),
                isError: true
            )
        }
        let quality = min(max(arguments["quality"]?.intValue ?? 80, 1), 95)
        let maxDimension = max(arguments["max_dimension"]?.intValue ?? 1280, 0)
        let outFile = arguments["out_file"]?.stringValue
        let session = arguments["session"]?.stringValue

        var virtualIDs: Set<UInt32> = []
        let adResp: JSONValue?
        do {
            adResp = try await upstream.callTool(name: "agent_display", arguments: .object(["action": .string("list")]))
        } catch let err as UpstreamError {
            if let abort = err.toAbort(using: isAborted) {
                return abort.toToolResult()
            }
            adResp = nil
        } catch {
            adResp = nil
        }
        if let adResp, let arr = adResp["structuredContent"]?["displays"]?.arrayValue {
            for item in arr {
                if let rawID = item["display_id"]?.intValue, let did = UInt32(exactly: rawID) {
                    virtualIDs.insert(did)
                }
            }
        }
        if let abort = isAborted?() {
            return abort.toToolResult()
        }
        let displays = TopologyService.collectDisplays(virtualDisplayIDs: virtualIDs, skyLight: skyLight)
        guard !displays.isEmpty else {
            return JSONRPC.toolResult(
                text: "No active displays found.",
                structuredContent: .object(["code": .string("no_displays")]),
                isError: true
            )
        }

        // display_id 解決（負値や範囲外整数でのトラップを防止する）
        let targetDisplay: DisplayDescriptor?
        if let rawVal = arguments["display_id"], rawVal != .null {
            if let reqInt = rawVal.intValue {
                guard let validID = UInt32(exactly: reqInt), validID > 0 else {
                    return JSONRPC.toolResult(
                        text: "Invalid display_id '\(reqInt)'. Must be a positive 32-bit integer or 'primary'.",
                        structuredContent: .object(["code": .string("invalid_arguments")]),
                        isError: true
                    )
                }
                targetDisplay = displays.first { $0.displayID == validID }
            } else if let reqStr = rawVal.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !reqStr.isEmpty {
                if reqStr.lowercased() == "primary" || reqStr.lowercased() == "main" {
                    targetDisplay = displays.first(where: \.isMain) ?? displays.first
                } else if let parsed = UInt32(reqStr), parsed > 0 {
                    targetDisplay = displays.first { $0.displayID == parsed }
                } else {
                    return JSONRPC.toolResult(
                        text: "Invalid display_id '\(reqStr)'. Must be a positive integer or 'primary'.",
                        structuredContent: .object(["code": .string("invalid_arguments")]),
                        isError: true
                    )
                }
            } else {
                return JSONRPC.toolResult(
                    text: "Invalid display_id type. Expected positive integer or 'primary'.",
                    structuredContent: .object(["code": .string("invalid_arguments")]),
                    isError: true
                )
            }
        } else {
            targetDisplay = displays.first(where: \.isMain) ?? displays.first
        }

        guard let display = targetDisplay else {
            let available = displays.map { String($0.displayID) }.joined(separator: ", ")
            return JSONRPC.toolResult(
                text: "Target display not found. Available display_id values: [\(available)].",
                structuredContent: .object([
                    "code": .string("display_not_found"),
                    "available_display_ids": .array(displays.map { .int(Int64($0.displayID)) }),
                ]),
                isError: true
            )
        }

        let cgImage: CGImage
        var fallbackVia: String? = nil

        let hasScreenRecording = screenCaptureGrantedOverride ?? CGPreflightScreenCaptureAccess()
        if hasScreenRecording {
            do {
                cgImage = try await captureCGImage(for: display)
            } catch {
                if let abort = isAborted?() {
                    return abort.toToolResult()
                }
                return JSONRPC.toolResult(
                    text: "Failed to capture display \(display.displayID): \(error)",
                    structuredContent: .object([
                        "code": .string("capture_failed"),
                        "display_id": .int(Int64(display.displayID)),
                    ]),
                    isError: true
                )
            }
        } else if display.isMain {
            // メインディスプレイは CuaDriver.app の get_desktop_state 経由で画像を取得し、
            // 指定された format / quality / max_dimension と座標メタデータへ正規化して返す
            do {
                cgImage = try await captureMainViaUpstreamFallback(
                    maxDimension: maxDimension,
                    session: session,
                    upstream: upstream
                )
                fallbackVia = "cua-driver"
            } catch let err as UpstreamError {
                if let abort = err.toAbort(using: isAborted) {
                    return abort.toToolResult()
                }
                if let abort = isAborted?() {
                    return abort.toToolResult()
                }
                return JSONRPC.toolResult(
                    text: "Upstream fallback capture failed: \(err)",
                    structuredContent: .object([
                        "code": .string("capture_failed"),
                        "display_id": .int(Int64(display.displayID)),
                    ]),
                    isError: true
                )
            } catch {
                if let abort = isAborted?() {
                    return abort.toToolResult()
                }
                return JSONRPC.toolResult(
                    text: "Upstream fallback capture failed: \(error)",
                    structuredContent: .object([
                        "code": .string("capture_failed"),
                        "display_id": .int(Int64(display.displayID)),
                    ]),
                    isError: true
                )
            }
        } else {
            return JSONRPC.toolResult(
                text: "Screen Recording permission is not granted to CuaSkyBridge for display_id=\(display.displayID). Grant Screen Recording to CuaSkyBridge.app in System Settings > Privacy & Security, or use cua-driver's get_window_state({pid, window_id}) for windows on that display.",
                structuredContent: .object([
                    "code": .string("bridge_screen_recording_permission_required"),
                    "display_id": .int(Int64(display.displayID)),
                    "is_main": .bool(display.isMain),
                ]),
                isError: true
            )
        }

        guard let encoded = encodeImage(
            cgImage,
            format: format,
            quality: quality,
            maxDimension: maxDimension
        ) else {
            return JSONRPC.toolResult(
                text: "Failed to encode captured image.",
                structuredContent: .object(["code": .string("encode_failed")]),
                isError: true
            )
        }

        // 非同期ネイティブキャプチャ／エンコード中に緊急停止・切断・ブロックされた場合は画像返却とファイル保存を抑止する
        if let abort = isAborted?() {
            return abort.toToolResult()
        }

        let pppX = encoded.width > 0 ? display.width / Double(encoded.width) : 1.0
        let pppY = encoded.height > 0 ? display.height / Double(encoded.height) : 1.0

        var meta: [String: JSONValue] = [
            "display_id": .int(Int64(display.displayID)),
            "is_main": .bool(display.isMain),
            "is_virtual": .bool(display.isVirtual),
            "bounds": .object([
                "x": .double(display.x),
                "y": .double(display.y),
                "width": .double(display.width),
                "height": .double(display.height),
            ]),
            "scale_factor": .double(display.scaleFactor),
            "format": .string(format),
            "image_width": .int(Int64(encoded.width)),
            "image_height": .int(Int64(encoded.height)),
            "points_per_pixel_x": .double(pppX),
            "points_per_pixel_y": .double(pppY),
        ]
        if let fallbackVia {
            meta["fallback_via"] = .string(fallbackVia)
        }

        if let outFile, !outFile.isEmpty {
            if let abort = isAborted?() {
                return abort.toToolResult()
            }
            let expanded = (outFile as NSString).expandingTildeInPath
            let url = URL(fileURLWithPath: expanded)
            do {
                try FileManager.default.createDirectory(
                    at: url.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try encoded.data.write(to: url, options: .atomic)
                meta["screenshot_file_path"] = .string(url.path)
                return JSONRPC.toolResult(
                    text: "Captured display \(display.displayID) (\(encoded.width)x\(encoded.height) \(format)) to \(url.path).",
                    structuredContent: .object(meta)
                )
            } catch {
                return JSONRPC.toolResult(
                    text: "Failed to write screenshot to \(url.path): \(error.localizedDescription)",
                    structuredContent: .object(["code": .string("write_failed")]),
                    isError: true
                )
            }
        }

        let mimeType = format == "png" ? "image/png" : "image/jpeg"
        let imageBlock: JSONValue = .object([
            "type": .string("image"),
            "data": .string(encoded.data.base64EncodedString()),
            "mimeType": .string(mimeType),
        ])
        return JSONRPC.toolResult(
            text: "Captured display \(display.displayID) (\(encoded.width)x\(encoded.height) \(format), bounds=(\(Int(display.x)),\(Int(display.y)),\(Int(display.width))x\(Int(display.height)))).",
            structuredContent: .object(meta),
            extraContent: [imageBlock]
        )
    }

    /// 上流 `get_desktop_state` の PNG 画像（base64 または一時ファイル経由）をデコードして返す
    private static func captureMainViaUpstreamFallback(
        maxDimension: Int,
        session: String?,
        upstream: UpstreamCaller
    ) async throws -> CGImage {
        var args: [String: JSONValue] = [:]
        if maxDimension > 0 {
            args["max_image_dimension"] = .int(Int64(maxDimension))
        }
        if let session, !session.isEmpty {
            args["session"] = .string(session)
        }

        let resp = try await upstream.callTool(name: "get_desktop_state", arguments: .object(args))
        if resp["isError"]?.boolValue == true {
            let msg = resp["content"]?.arrayValue?.first?["text"]?.stringValue ?? "get_desktop_state returned error"
            throw NSError(domain: "DisplayCaptureService", code: 2, userInfo: [NSLocalizedDescriptionKey: msg])
        }

        // content の base64 画像ブロックからデコード
        if let contentArr = resp["content"]?.arrayValue {
            for item in contentArr where item["type"]?.stringValue == "image" {
                if let b64 = item["data"]?.stringValue,
                   let data = Data(base64Encoded: b64),
                   let src = CGImageSourceCreateWithData(data as CFData, nil),
                   let img = CGImageSourceCreateImageAtIndex(src, 0, nil) {
                    return img
                }
            }
        }

        throw NSError(domain: "DisplayCaptureService", code: 3, userInfo: [
            NSLocalizedDescriptionKey: "upstream get_desktop_state returned no decodable image"
        ])
    }

    private static func captureCGImage(for display: DisplayDescriptor) async throws -> CGImage {
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            if let scDisplay = content.displays.first(where: { $0.displayID == display.displayID }) {
                let filter = SCContentFilter(display: scDisplay, excludingWindows: [])
                let cfg = SCStreamConfiguration()
                let scale = max(display.scaleFactor, 1.0)
                cfg.width = Int(display.width * scale)
                cfg.height = Int(display.height * scale)
                cfg.showsCursor = true
                return try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)
            }
        } catch {
            // ScreenCaptureKit が一時的に失敗した場合は screencapture -R へフォールバック
        }
        return try captureViaScreencaptureCLI(bounds: CGRect(x: display.x, y: display.y, width: display.width, height: display.height))
    }

    private static func captureViaScreencaptureCLI(bounds: CGRect) throws -> CGImage {
        let tmpURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("cua-sky-cap-\(UUID().uuidString).png")
        defer { try? FileManager.default.removeItem(at: tmpURL) }

        let rectArg = "\(Int(bounds.origin.x)),\(Int(bounds.origin.y)),\(Int(bounds.size.width)),\(Int(bounds.size.height))"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        proc.arguments = ["-x", "-t", "png", "-R", rectArg, tmpURL.path]
        try proc.run()
        proc.waitUntilExit()

        guard proc.terminationStatus == 0,
              let src = CGImageSourceCreateWithURL(tmpURL as CFURL, nil),
              let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
            throw NSError(domain: "DisplayCaptureService", code: Int(proc.terminationStatus), userInfo: [
                NSLocalizedDescriptionKey: "screencapture exited with \(proc.terminationStatus)"
            ])
        }
        return img
    }

    private struct EncodedImage {
        let data: Data
        let width: Int
        let height: Int
    }

    private static func encodeImage(
        _ image: CGImage,
        format: String,
        quality: Int,
        maxDimension: Int
    ) -> EncodedImage? {
        let origW = image.width
        let origH = image.height
        let targetImage: CGImage

        if maxDimension > 0 && max(origW, origH) > maxDimension {
            let ratio = Double(maxDimension) / Double(max(origW, origH))
            let newW = max(1, Int((Double(origW) * ratio).rounded()))
            let newH = max(1, Int((Double(origH) * ratio).rounded()))
            let colorSpace = CGColorSpaceCreateDeviceRGB()
            guard let ctx = CGContext(
                data: nil,
                width: newW,
                height: newH,
                bitsPerComponent: 8,
                bytesPerRow: 0,
                space: colorSpace,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            ) else {
                return nil
            }
            ctx.interpolationQuality = .high
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: newW, height: newH))
            guard let resized = ctx.makeImage() else { return nil }
            targetImage = resized
        } else {
            targetImage = image
        }

        let mutableData = NSMutableData()
        let utType = (format == "png") ? UTType.png.identifier : UTType.jpeg.identifier
        guard let dest = CGImageDestinationCreateWithData(mutableData, utType as CFString, 1, nil) else {
            return nil
        }

        var props: [CFString: Any] = [:]
        if format == "jpeg" {
            props[kCGImageDestinationLossyCompressionQuality] = Double(quality) / 100.0
        }
        CGImageDestinationAddImage(dest, targetImage, props as CFDictionary)
        guard CGImageDestinationFinalize(dest) else { return nil }

        return EncodedImage(
            data: mutableData as Data,
            width: targetImage.width,
            height: targetImage.height
        )
    }
}
