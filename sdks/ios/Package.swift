// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "OGSDK",
    platforms: [
        .iOS(.v15),
        .macOS(.v13)
    ],
    products: [
        // App Store compliant XCFramework target — zero non-store billing or external payment bypass code linked.
        .library(name: "OGSDKStoreSafe", targets: ["OGSDKStoreSafe"]),
        .library(name: "OGSDKWebPortalMiniApp", targets: ["OGSDKWebPortalMiniApp"])
    ],
    targets: [
        .target(
            name: "OGSDKCore",
            path: "Sources/OGSDKCore",
            resources: [
                .process("Resources/PrivacyInfo.xcprivacy")
            ]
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
        .executableTarget(
            name: "OGSDKVerifyCLI",
            dependencies: [
                "OGSDKCore",
                "OGSDKStoreSafe"
            ],
            path: "Sources/OGSDKVerifyCLI"
        ),
        .testTarget(
            name: "OGSDKTests",
            dependencies: [
                "OGSDKCore",
                "OGSDKStoreSafe",
                "OGSDKWebPortalMiniApp"
            ],
            path: "Tests/OGSDKTests"
        )
    ]
)
