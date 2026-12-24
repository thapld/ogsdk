import { attachWindowOgsGlobal } from "../../core/client.ts";
import type { OgsBillingProfile, OgsInitConfig } from "../../core/types.ts";
import {
  NON_STORE_OTA_BUNDLE_TYPES,
  OgsClient,
  createNonStoreGlobalOgsBridge,
  type OgsNonStoreGlobalBridge,
} from "../shared-non-store.ts";

export * from "../../core/index.ts";
export * from "../shared-non-store.ts";

export const WEB_PORTAL_MINIAPP_PROFILE: OgsBillingProfile = Object.freeze({
  buildProfile: "WEB_PORTAL_MINIAPP",
  allowedProviders: Object.freeze([
    "VNPAY",
    "MOMO",
    "VIETQR",
    "STRIPE",
    "USDT",
    "SCRATCH_CARD",
    "OGS_PLATFORM_COIN",
  ]),
  allowedFeatures: Object.freeze([
    "AUTH_OIDC",
    "PASSKEY",
    "TELEGRAM_MINIAPP",
    "SMS_OTP",
    "GUEST",
    "DYNAMIC_CHECKOUT",
    "REWARDED_ADS_SSV",
    "REMOTE_CONFIG",
    "ASSETS_I18N",
    "OTA_HOT_UPDATE",
    "OTA_DIRECT_APK",
    "TELEMETRY",
  ]),
  allowedOtaBundleTypes: NON_STORE_OTA_BUNDLE_TYPES,
});

export class WebPortalMiniAppClient extends OgsClient {
  constructor(config: OgsInitConfig) {
    super(config, WEB_PORTAL_MINIAPP_PROFILE);
  }
}

export function createWebPortalMiniAppClient(config: OgsInitConfig): WebPortalMiniAppClient {
  return new WebPortalMiniAppClient(config);
}

export function createGlobalOgsBridge(): OgsNonStoreGlobalBridge<WebPortalMiniAppClient> {
  return createNonStoreGlobalOgsBridge(
    (config) => new WebPortalMiniAppClient(config),
    WEB_PORTAL_MINIAPP_PROFILE.buildProfile,
  );
}

export { attachWindowOgsGlobal };
