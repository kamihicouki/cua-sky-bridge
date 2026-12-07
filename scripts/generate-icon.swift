#!/usr/bin/env swift
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

// CuaSkyBridge.app 用の .iconset PNG 群（16〜1024px）を生成するスタンドアロンスクリプト
guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: generate-icon.swift <output.iconset>\n", stderr)
    exit(1)
}

let outputDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)

let specs: [(name: String, pixels: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

func drawIcon(size: Int) -> CGImage? {
    let s = CGFloat(size)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: size,
        height: size,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        return nil
    }

    // CoreGraphics 原点は左下なのでそのまま描画できる
    let pad = s * 0.06
    let bgRect = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let corner = s * 0.22
    let bgPath = CGPath(roundedRect: bgRect, cornerWidth: corner, cornerHeight: corner, transform: nil)

    // 深いスレート〜インディゴのグラデーション背景
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()
    let bgColors = [
        CGColor(red: 0.07, green: 0.11, blue: 0.22, alpha: 1.0),
        CGColor(red: 0.15, green: 0.24, blue: 0.46, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: 0, y: 0),
            end: CGPoint(x: s, y: s),
            options: []
        )
    }
    ctx.restoreGState()

    // 背景枠の微細なハイライト
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 0.45, green: 0.65, blue: 1.0, alpha: 0.35))
    ctx.setLineWidth(max(1.0, s * 0.015))
    ctx.strokePath()
    ctx.restoreGState()

    // 背面ディスプレイ/Space フレーム（半透明シアン）
    let backRect = CGRect(x: s * 0.20, y: s * 0.36, width: s * 0.46, height: s * 0.34)
    let backPath = CGPath(roundedRect: backRect, cornerWidth: s * 0.06, cornerHeight: s * 0.06, transform: nil)
    ctx.saveGState()
    ctx.addPath(backPath)
    ctx.setFillColor(CGColor(red: 0.20, green: 0.62, blue: 0.96, alpha: 0.28))
    ctx.fillPath()
    ctx.addPath(backPath)
    ctx.setStrokeColor(CGColor(red: 0.45, green: 0.80, blue: 1.0, alpha: 0.90))
    ctx.setLineWidth(max(1.2, s * 0.028))
    ctx.strokePath()
    ctx.restoreGState()

    // 前面ディスプレイ/Space フレーム（明るい白〜青）
    let frontRect = CGRect(x: s * 0.34, y: s * 0.24, width: s * 0.46, height: s * 0.34)
    let frontPath = CGPath(roundedRect: frontRect, cornerWidth: s * 0.06, cornerHeight: s * 0.06, transform: nil)
    ctx.saveGState()
    ctx.addPath(frontPath)
    ctx.setFillColor(CGColor(red: 0.12, green: 0.22, blue: 0.42, alpha: 0.92))
    ctx.fillPath()
    ctx.addPath(frontPath)
    ctx.setStrokeColor(CGColor(red: 0.94, green: 0.97, blue: 1.0, alpha: 0.96))
    ctx.setLineWidth(max(1.2, s * 0.030))
    ctx.strokePath()
    ctx.restoreGState()

    // 2つの画面を結ぶ非干渉ブリッジ線（エメラルド）
    let p1 = CGPoint(x: s * 0.36, y: s * 0.60)
    let p2 = CGPoint(x: s * 0.64, y: s * 0.38)
    ctx.saveGState()
    ctx.setStrokeColor(CGColor(red: 0.20, green: 0.88, blue: 0.62, alpha: 1.0))
    ctx.setLineWidth(max(1.4, s * 0.035))
    ctx.setLineCap(.round)
    ctx.move(to: p1)
    ctx.addLine(to: p2)
    ctx.strokePath()

    // 両端ノード
    let r = max(2.0, s * 0.055)
    for pt in [p1, p2] {
        let dot = CGRect(x: pt.x - r, y: pt.y - r, width: r * 2, height: r * 2)
        ctx.setFillColor(CGColor(red: 0.25, green: 0.95, blue: 0.68, alpha: 1.0))
        ctx.fillEllipse(in: dot)
    }
    ctx.restoreGState()

    return ctx.makeImage()
}

for spec in specs {
    guard let img = drawIcon(size: spec.pixels) else {
        fputs("Failed to render icon size \(spec.pixels)\n", stderr)
        exit(1)
    }
    let outURL = outputDir.appendingPathComponent(spec.name)
    guard let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        fputs("Failed to create image destination for \(spec.name)\n", stderr)
        exit(1)
    }
    CGImageDestinationAddImage(dest, img, nil)
    guard CGImageDestinationFinalize(dest) else {
        fputs("Failed to write \(spec.name)\n", stderr)
        exit(1)
    }
}
