// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "OGSDK",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(name: "OGSDKStoreSafe", targets: ["OGSDKStoreSafe"]),
        .library(name: "OGSDKWebPortalMiniApp", targets: ["OGSDKWebPortalMiniApp"]),
    ],
    targets: [
        .target(
            name: "OGSDKCore",
            path: "sdks/ios/Sources/OGSDKCore",
            resources: [
                .process("Resources/PrivacyInfo.xcprivacy"),
            ]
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
    ]
)
