# OGSDK v1 — Universal Thin Native Client SDKs

Thin Native Client SDKs for integrating games and apps with an OGS Gateway:

- **Android (`sdks/android/`)**: Pure-Kotlin AAR library (`minSdk 24`, `compileSdk 35`, JVM 17) with 2 compile-time flavors (`storeSafe`, `webPortalMiniapp`).
- **iOS (`sdks/ios/`, root `Package.swift`)**: Swift 6 SwiftPM package (`iOS 15+`) with 2 compile-time products (`OGSDKStoreSafe`, `OGSDKWebPortalMiniApp`).
- **Unity (`sdks/unity/`)**: Unity Package Manager (`com.ogsstudio.ogsdk`, Unity `2022.3+`) with fail-closed `BuildProfileValidator` and Android JNI / iOS `@_cdecl` / WebGL `.jslib` bridges.
- **Web / MiniApp (`sdks/web/`)**: TypeScript ESM + UMD (`@ogs-studio/ogsdk-web`) with pure-TS RFC 8032 Ed25519 verification, ZIP Central Directory inspection, and 2 isolated profile entrypoints (`store-safe`, `web-portal-miniapp`).
- **Public Contracts (`contracts/`)**: Sanitized OpenAPI 3.1 (`ogsdk-v1.yaml`, `s2s-fulfillment.yaml`), JSON Schema 2020-12, and Golden Test Vectors.

## 2 Fail-Closed Compile-Time Build Profiles

| Profile | Target Stores | Payment Methods | OTA `bundle_type` |
| :--- | :--- | :--- | :--- |
| `STORE_SAFE` | Apple App Store, Google Play | `APPLE_IAP`, `GOOGLE_IAP` only | `WEB_BUNDLE_ZIP`, `UNITY_ADDRESSABLES`, `COCOS_MANIFEST`, `RN_JS_BUNDLE`, `ASSET_PACK_ZIP` (zero `DIRECT_APK`) |
| `WEB_PORTAL_MINIAPP` | Web/H5, Direct APK, MiniApps | Web payment plugins (`VNPAY`, `MOMO`, `VIETQR`, `STRIPE`, `USDT`, `SCRATCH_CARD`, `OGS_PLATFORM_COIN`) | All 6 bundle types including `DIRECT_APK` |

## Documentation

- Developer Portal: `https://docs.demoncip.store`
- AI Agent Index: `https://docs.demoncip.store/llms.txt`

## License

Apache License 2.0 — see [LICENSE](./LICENSE).
