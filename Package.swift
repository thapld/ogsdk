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
            path: "sdks/ios/Sources/OGSDKCore"
        ),
        .target(
            name: "OGSDKStoreSafe",
            dependencies: ["OGSDKCore"],
            path: "sdks/ios/Sources/OGSDKStoreSafe",
            swiftSettings: [.define("OGS_PROFILE_STORE_SAFE")]
        ),
        .target(
            name: "OGSDKWebPortalMiniApp",
            dependencies: ["OGSDKCore"],
            path: "sdks/ios/Sources/OGSDKWebPortalMiniApp",
            swiftSettings: [.define("OGS_PROFILE_WEB_PORTAL_MINIAPP")]
        ),
        .target(
            name: "OGSDKWhitelabelCasino",
            dependencies: ["OGSDKCore"],
            path: "sdks/ios/Sources/OGSDKWhitelabelCasino",
            swiftSettings: [.define("OGS_PROFILE_WHITELABEL_CASINO")]
        ),
        .target(
            name: "OGSDKQuickSDKShim",
            dependencies: ["OGSDKCore"],
            path: "sdks/ios/Sources/OGSDKQuickSDKShim",
            swiftSettings: [.define("OGS_PROFILE_QUICKSDK_SHIM")]
        )
    ]
)
