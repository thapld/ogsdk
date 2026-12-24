// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "OGSDK",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        // App Store compliant XCFramework target — zero non-store billing or external payment code linked.
        .library(name: "OGSDKStoreSafe", targets: ["OGSDKStoreSafe"]),
        .library(name: "OGSDKWebPortalMiniApp", targets: ["OGSDKWebPortalMiniApp"]),
        .library(name: "OGSDKWhitelabelCasino", targets: ["OGSDKWhitelabelCasino"]),
        .library(name: "OGSDKQuickSDKShim", targets: ["OGSDKQuickSDKShim"])
    ],
    targets: [
        .target(
            name: "OGSDKCore",
            path: "Sources/OGSDKCore"
        ),
        .target(
            name: "OGSDKStoreSafe",
            dependencies: ["OGSDKCore"],
            path: "Sources/OGSDKStoreSafe",
            swiftSettings: [.define("OGS_PROFILE_STORE_SAFE")]
        ),
        .target(
            name: "OGSDKWebPortalMiniApp",
            dependencies: ["OGSDKCore"],
            path: "Sources/OGSDKWebPortalMiniApp",
            swiftSettings: [.define("OGS_PROFILE_WEB_PORTAL_MINIAPP")]
        ),
        .target(
            name: "OGSDKWhitelabelCasino",
            dependencies: ["OGSDKCore"],
            path: "Sources/OGSDKWhitelabelCasino",
            swiftSettings: [.define("OGS_PROFILE_WHITELABEL_CASINO")]
        ),
        .target(
            name: "OGSDKQuickSDKShim",
            dependencies: ["OGSDKCore"],
            path: "Sources/OGSDKQuickSDKShim",
            swiftSettings: [.define("OGS_PROFILE_QUICKSDK_SHIM")]
        )
    ]
)
