import {
  OgsCoreClient,
  attachWindowOgsGlobal,
  createCoreGlobalOgsBridge,
  type OgsGlobalBridge,
} from "../../core/client.ts";
import { STORE_SAFE_OTA_BUNDLE_TYPES } from "../../core/ota.ts";
import type { OgsBillingProfile, OgsInitConfig } from "../../core/types.ts";

export * from "../../core/index.ts";

/**
 * Compile-time STORE_SAFE profile locked strictly to App Store / Google Play IAP
 * and store-compliant OTA hot-update bundle types.
 */
export const STORE_SAFE_PROFILE: OgsBillingProfile = Object.freeze({
  buildProfile: "STORE_SAFE",
  allowedProviders: Object.freeze(["APPLE_IAP", "GOOGLE_IAP"]),
  allowedFeatures: Object.freeze([
    "AUTH_OIDC",
    "PASSKEY",
    "GUEST",
    "STORE_IAP",
    "SUBSCRIPTIONS",
    "REWARDED_ADS_SSV",
    "REMOTE_CONFIG",
    "ASSETS_I18N",
    "OTA_HOT_UPDATE",
    "TELEMETRY",
  ]),
  allowedOtaBundleTypes: STORE_SAFE_OTA_BUNDLE_TYPES,
});

/**
 * Strict STORE_SAFE client entrypoint.
 * Contains only store-compliant Identity, Config/Manifest, Store IAP, Rewarded Ads, and Store-Safe OTA APIs.
 */
export class StoreSafeClient extends OgsCoreClient {
  constructor(config: OgsInitConfig) {
    super(config, STORE_SAFE_PROFILE);
  }
}

export function createStoreSafeClient(config: OgsInitConfig): StoreSafeClient {
  return new StoreSafeClient(config);
}

/**
 * Creates a strict STORE_SAFE global OGSDK bridge (for window.OGSDK / Unity WebGL .jslib).
 * Exposes real init(config) and zero non-store billing, messaging, or sideload methods.
 */
export function createGlobalOgsBridge(): OgsGlobalBridge<StoreSafeClient> {
  return createCoreGlobalOgsBridge(
    (config) => new StoreSafeClient(config),
    STORE_SAFE_PROFILE.buildProfile,
  );
}

export { attachWindowOgsGlobal };
