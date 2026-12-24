# OGSDK (`v1.0.0`) — Universal Thin Native Client SDKs

Official public client SDK distribution for **OGS Studio** across **Android (Kotlin/Java AAR)**, **iOS (Swift 6 / `@objc` SwiftPM)**, **Unity (C# UPM)**, and **Web / H5 / MiniApp (TypeScript ESM & UMD)**, together with sanitized **OpenAPI 3.1 / JSON Schema / Golden Test Vector** contracts.

- **Developer Portal (VI / EN):** https://docs.demoncip.store
- **AI-Agent Machine Index (`llms.txt`):** https://docs.demoncip.store/llms.txt
- **Prebuilt Release Artifacts (`v1.0.0`):** https://github.com/thapld/ogsdk/releases/tag/v1.0.0

## One Build Serves All Domains

Every OGSDK artifact is environment-agnostic. Configure your gateway `baseUrl` and `appKey` at runtime inside `init(...)` — never fork the SDK per studio or domain.

## Quick Install (`v1.0.0`)

### Android (Google Play `STORE_SAFE` AAR)
Download `ogsdk-android-storeSafe-v1.0.0.aar` from [Releases](https://github.com/thapld/ogsdk/releases/tag/v1.0.0), verify with `SHA256SUMS.txt`, and place into `app/libs/`:
```kotlin
dependencies {
    implementation(files("libs/ogsdk-android-storeSafe-v1.0.0.aar"))
}
```
Requirements: `minSdk >= 24`, `compileSdk >= 24` (built against API 35), JVM 17, `kotlin-stdlib` `2.1+` (zero extra third-party runtime dependencies).

### iOS (Swift Package Manager)
Add `https://github.com/thapld/ogsdk.git` (`from: "1.0.0"`) in Xcode or `Package.swift` and link the **`OGSDKStoreSafe`** product for App Store builds:
```swift
dependencies: [
    .package(url: "https://github.com/thapld/ogsdk.git", from: "1.0.0")
]
```

### Unity (UPM C# Package)
Install `ogsdk-unity-v1.0.0.tgz` via Unity Package Manager (**Add package from tarball...**) or reference directly via Git URL:
```json
{
  "dependencies": {
    "com.ogsstudio.ogsdk": "https://github.com/thapld/ogsdk.git?path=/sdks/unity#v1.0.0"
  }
}
```
Set exactly one Scripting Define Symbol (`OGS_PROFILE_STORE_SAFE` for iOS App Store / Google Play AAB builds).

### Web / H5 / Capacitor / MiniApp
```sh
npm install https://github.com/thapld/ogsdk/releases/download/v1.0.0/ogsdk-web-v1.0.0.tgz
```
Import `@ogs-studio/ogsdk-web/store-safe` for store builds or `@ogs-studio/ogsdk-web/web-portal-miniapp` for Web/MiniApp builds.

## Compile-Time Store Isolation (`STORE_SAFE`)

All 4 platforms enforce fail-closed compile-time isolation between `STORE_SAFE` and non-store profiles (`WEB_PORTAL_MINIAPP`, `WHITELABEL_CASINO`, `QUICKSDK_SHIM`), verified against the 30 forbidden patterns in [`sdks/profiles.json`](./sdks/profiles.json).

## Directory Structure

| Path | Description |
| :--- | :--- |
| `sdks/android/` | Thin Native Kotlin/Java Android library (4 Gradle flavors, 22-method Unity JNI bridge) |
| `sdks/ios/` | Swift 6 / `@objc` package (`Package.swift` also mirrored at repo root for direct SwiftPM) |
| `sdks/unity/` | Unity UPM package (`Runtime/`, `Editor/`, `Tests/`, WebGL `.jslib`, 30+ unique `.meta` GUIDs) |
| `sdks/web/` | TypeScript ESM/UMD SDK with pure-TS RFC 8032 Ed25519 & ZIP Central Directory parser |
| `contracts/` | Sanitized public OpenAPI 3.1 specs, JSON Schemas (2020-12), and Golden Test Vectors |
