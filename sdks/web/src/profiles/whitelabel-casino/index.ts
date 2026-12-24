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

export type WhitelabelWalletOwnershipMode =
  | "APP_OWNED_LEDGER"
  | "OGS_MANAGED_WALLET"
  | "EXTERNAL_SEAMLESS";

export const WHITELABEL_CASINO_PROFILE: OgsBillingProfile = Object.freeze({
  buildProfile: "WHITELABEL_CASINO",
  allowedProviders: Object.freeze([
    "EXTERNAL_SEAMLESS",
    "USDT",
    "VNPAY",
    "MOMO",
    "VIETQR",
    "OGS_PLATFORM_COIN",
  ]),
  allowedFeatures: Object.freeze([
    "AUTH_OIDC",
    "SMS_OTP",
    "TELEGRAM_MINIAPP",
    "DYNAMIC_CHECKOUT",
    "EXTERNAL_SEAMLESS",
    "REMOTE_CONFIG",
    "ASSETS_I18N",
    "OTA_HOT_UPDATE",
    "OTA_DIRECT_APK",
    "TELEMETRY",
  ]),
  allowedOtaBundleTypes: NON_STORE_OTA_BUNDLE_TYPES,
});

export class WhitelabelCasinoClient extends OgsClient {
  constructor(config: OgsInitConfig) {
    super(config, WHITELABEL_CASINO_PROFILE);
  }
}

export function createWhitelabelCasinoClient(config: OgsInitConfig): WhitelabelCasinoClient {
  return new WhitelabelCasinoClient(config);
}

export function createGlobalOgsBridge(): OgsNonStoreGlobalBridge<WhitelabelCasinoClient> {
  return createNonStoreGlobalOgsBridge(
    (config) => new WhitelabelCasinoClient(config),
    WHITELABEL_CASINO_PROFILE.buildProfile,
  );
}

export { attachWindowOgsGlobal };
