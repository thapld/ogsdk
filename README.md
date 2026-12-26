# OGSDK v2.1.0 — Universal Thin Native Client SDKs & Thin Server Helpers

Thin Native Client SDKs (16 ergonomic namespaces including `ogsdk.assets` Multi-CDN failover + SHA-256 verification, `ogsdk.lobby`, Pluggable Partner SSO, and Per-Game OTA v2g) and lightweight `APP_OWNED_LEDGER` Server Helper packages for integrating games and apps with an OGS Gateway:

- **Android (`sdks/android/`)**: Pure-Kotlin AAR library (`minSdk 24`, `compileSdk 35`, JVM 17) with 2 compile-time flavors (`storeSafe`, `webPortalMiniapp`), pure Android Keystore AES-256-GCM session storage, backup exclusion XML rules, narrowed ProGuard rules, 2FA/Step-Up, Trusted Device ES256, native ALTCHA SHA-256 PoW, LiveOps, and zero-PII Telemetry.
- **iOS (`sdks/ios/`, root `Package.swift`)**: Swift 6 SwiftPM package (`iOS 15+`) with 2 compile-time products (`OGSDKStoreSafe`, `OGSDKWebPortalMiniApp`), `PrivacyInfo.xcprivacy` (`CA92.1`), Keychain `AfterFirstUnlockThisDeviceOnly` session storage, `actor` single-flight refresh, 2FA/Step-Up, Passkey, Trusted Device ES256, native ALTCHA PoW, LiveOps, and zero-PII Telemetry.
- **Unity (`sdks/unity/`)**: Unity Package Manager (`com.ogsstudio.ogsdk`, Unity `2022.3+`) with fail-closed `BuildProfileValidator`, `OgsPostBuildProcessor`, Play Mode `OgsEditorMockBridge`, `IOgsSecureStorage` (never `PlayerPrefs` for tokens), native ALTCHA PoW, and Android JNI / iOS `@_cdecl` / WebGL `.jslib` bridges.
- **Web / MiniApp (`sdks/web/`)**: Strict TypeScript ESM + UMD (`@ogs-studio/ogsdk-web`) with pure-TS RFC 8032 Ed25519 verification, ZIP Central Directory inspection, `navigator.locks` cross-tab refresh, WebCrypto non-extractable ES256 Trusted Devices, WebAuthn Passkey helper, native ALTCHA PoW, LiveOps, and 2 isolated profile entrypoints (`store-safe`, `web-portal-miniapp`).
- **Thin Server Helper SDKs (`packages/server-go/`, `packages/server-ts/`, `packages/server-rust/`)**: `JWKSVerifier` (EdDSA `at+jwt` + `sv` revocation cache), `WebhookVerifier` (Ed25519 + HMAC-SHA256 + `±300s` for pure `APP_OWNED_LEDGER` Billing, Ads SSV, and LiveOps fulfillment), `CdnAdminClient` (Multi-Bucket storage profiles & direct-to-S3 single/multipart uploads), and `verifySignedCdnUrl`.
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
