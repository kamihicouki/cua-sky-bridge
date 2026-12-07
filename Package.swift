// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "cua-sky-bridge",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "CuaSkyBridgeCore",
            targets: ["CuaSkyBridgeCore"]
        ),
        .executable(
            name: "cua-sky-bridge",
            targets: ["CuaSkyBridge"]
        )
    ],
    targets: [
        .target(
            name: "CuaSkyBridgeCore",
            path: "Sources/CuaSkyBridgeCore",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ],
            linkerSettings: [
                .linkedFramework("Foundation"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("ColorSync"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("AppKit"),
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("ImageIO"),
                .linkedFramework("UniformTypeIdentifiers")
            ]
        ),
        .executableTarget(
            name: "CuaSkyBridge",
            dependencies: ["CuaSkyBridgeCore"],
            path: "Sources/CuaSkyBridge",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ],
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("CoreGraphics")
            ]
        ),
        .testTarget(
            name: "CuaSkyBridgeTests",
            dependencies: ["CuaSkyBridgeCore"],
            path: "Tests/CuaSkyBridgeTests",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ]
        )
    ]
)
