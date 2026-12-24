import type { OtaNativeCryptoBridge } from "./ed25519.ts";
import type {
  OtaRollbackEvent,
  OtaStateStorage,
  OtaWatchdogTimerAdapter,
} from "./ota.ts";

/**
 * Canonical decimal string matching contracts/openapi/ogsdk-v1.yaml DecimalAmount:
 * ^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$
 * Never represented as a JavaScript number.
 */
export type DecimalAmount = string;

export type OgsRuntimePlatform =
  | "ANDROID"
  | "IOS"
  | "UNITY_ANDROID"
  | "UNITY_IOS"
  | "WEB"
  | "TELEGRAM_MINIAPP";

export type OgsManifestPlatform = "ANDROID" | "IOS" | "WEB" | "UNITY";

export type OgsAuthMethod =
  | "APPLE"
  | "GOOGLE"
  | "PASSKEY"
  | "TELEGRAM_MINIAPP"
  | "SMS_OTP"
  | "GUEST";

export type CoreWalletOwnershipMode =
  | "APP_OWNED_LEDGER"
  | "OGS_MANAGED_WALLET"
  | (string & {});

export type StoreIapProvider = "APPLE_IAP" | "GOOGLE_IAP";

export type AdNetwork = "ADMOB" | "APPLOVIN_MAX" | "IRONSOURCE" | "UNITY_ADS";

export type BillingOrderStatus =
  | "PENDING"
  | "VERIFIED"
  | "FULFILLMENT_PENDING"
  | "FULFILLED"
  | "REFUNDED"
  | "CHARGEBACK";

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface OgsBillingProfile {
  readonly buildProfile: string;
  readonly allowedProviders: readonly string[];
  readonly allowedFeatures?: readonly string[];
  readonly allowedOtaBundleTypes?: readonly string[];
}

export interface OgsSession {
  readonly access_token: string;
  readonly refresh_token: string;
  readonly token_type: "Bearer";
  readonly expires_in: number;
  readonly openid: string;
  readonly legacy_uid?: string;
}

export interface OgsSessionStore {
  get(): OgsSession | null;
  set(session: OgsSession): void;
  clear(): void;
}

export interface OgsInitConfig {
  readonly baseUrl: string;
  readonly appId: string;
  readonly appKey?: string;
  readonly tenantId?: string;
  readonly tenantHint?: string;
  readonly locale?: string;
  readonly version: string;
  readonly platform?: OgsRuntimePlatform;
  readonly manifestPlatform?: OgsManifestPlatform;
  readonly timeoutMs?: number;
  readonly allowInsecureLocalhost?: boolean;
  readonly fetchImpl?: FetchLike;
  readonly sessionStore?: OgsSessionStore;
  readonly otaPublicKeys?: Readonly<Record<string, string>>;
  readonly otaDefaultPublicKeyB64?: string;
  readonly otaWatchdogTimeoutMs?: number;
  readonly otaWatchdogTimer?: OtaWatchdogTimerAdapter;
  readonly otaStateStorage?: OtaStateStorage;
  readonly otaNativeCryptoBridge?: OtaNativeCryptoBridge;
  readonly otaInitialBundleVersion?: string;
  readonly otaMaxInflatedBytes?: number;
  readonly otaOnBootRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
}

export interface TargetScope {
  readonly server_id?: string;
  readonly role_id?: string;
  readonly content_ref?: string;
}

export interface ManifestUrls {
  readonly i18n: string;
  readonly fonts: string;
  readonly art: string;
  readonly audio: string;
}

export interface AdPlacementConfig {
  readonly placementId: string;
  readonly network: string;
  readonly dailyCap: number;
}

export interface RuntimePaymentPolicy {
  readonly allowedMethods: readonly string[];
  readonly walletOwnershipMode: CoreWalletOwnershipMode;
}

export interface RuntimeConfigResponse {
  readonly tenantId: string;
  readonly appId: string;
  readonly configHash: string;
  readonly buildProfile: string;
  readonly authMethods: readonly OgsAuthMethod[];
  readonly paymentPolicy: RuntimePaymentPolicy;
  readonly adPlacements: readonly AdPlacementConfig[];
  readonly manifestUrls: ManifestUrls;
  readonly maintenance: boolean;
  readonly minVersion: string;
  readonly forceUpdate: boolean;
  readonly featureFlags: Readonly<Record<string, boolean | string | number>>;
}

export interface GameManifestFont {
  readonly family: string;
  readonly url: string;
  readonly sha256: string;
}

export interface GameManifestSku {
  readonly sku_id: string;
  readonly currency: string;
  readonly price_dec: DecimalAmount;
}

export interface GameManifestResponse {
  readonly game_slug: string;
  readonly tenant_id: string;
  readonly locale: string;
  readonly config_hash: string;
  readonly fonts: readonly GameManifestFont[];
  readonly i18n: string;
  readonly art: Readonly<Record<string, string>>;
  readonly audio: Readonly<Record<string, string>>;
  readonly skus: readonly GameManifestSku[];
}

export interface JwkEd25519 {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly alg: "EdDSA";
  readonly use: "sig";
  readonly kid: string;
  readonly x: string;
}

export interface JwksDocument {
  readonly keys: readonly JwkEd25519[];
}

export interface OgsJwtClaims {
  readonly iss: string;
  readonly aud: readonly string[];
  readonly sub: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly role: string;
  readonly sv: number;
  readonly is_guest?: boolean;
  readonly age?: number;
  readonly legacy_uid?: string;
  readonly iat: number;
  readonly exp: number;
}

export interface GuestLoginRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly device_id_hash: string;
  readonly locale?: string;
}

export interface OAuthTokenRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly id_token: string;
  readonly nonce?: string;
  readonly display_name?: string;
}

export type AuthTokenPairResponse = OgsSession;

export interface PasskeyBeginResponse {
  readonly challenge_id: string;
  readonly options: Readonly<Record<string, unknown>>;
}

export interface PasskeyFinishRequest {
  readonly challenge_id: string;
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly label?: string;
  readonly credential: Readonly<Record<string, unknown>>;
}

export interface PasskeySummary {
  readonly credential_id: string;
  readonly label: string;
  readonly transports: readonly string[];
  readonly backup_eligible: boolean;
  readonly backup_state: boolean;
  readonly created_at: string;
  readonly last_used_at?: string;
}

export interface PlayerRoleReport {
  readonly app_id?: string;
  readonly server_id: string;
  readonly server_name: string;
  readonly role_id: string;
  readonly role_name: string;
  readonly role_level: number;
  readonly vip_level?: number;
}

export interface PlayerRoleReportResponse {
  readonly recorded: boolean;
}

export interface CheckoutSheetRequest {
  readonly sku_id: string;
  readonly country_code: string;
  readonly target_scope?: TargetScope;
}

export interface CheckoutSheetMethod {
  readonly provider: string;
  readonly display_name: string;
  readonly flow_type: string;
}

export interface CheckoutSheetResponse {
  readonly sku_id: string;
  readonly currency: string;
  readonly price_dec: DecimalAmount;
  readonly build_profile: string;
  readonly methods: readonly CheckoutSheetMethod[];
}

export interface IapVerifyRequest {
  readonly provider: StoreIapProvider;
  readonly sku_id: string;
  readonly product_id: string;
  readonly signed_transaction_jws?: string;
  readonly purchase_token?: string;
  readonly target_scope?: TargetScope;
  readonly out_order_no?: string;
  readonly extras_params?: string;
}

export interface BillingOrderResponse {
  readonly external_order_id: string;
  readonly status: BillingOrderStatus;
  readonly sku_id: string;
  readonly currency: string;
  readonly gross_fiat_dec: DecimalAmount;
  readonly wallet_ownership_mode: CoreWalletOwnershipMode;
  readonly checkout_url?: string;
}

export interface AdIntentRequest {
  readonly placement_id: string;
  readonly target_scope?: TargetScope;
}

export interface AdIntentResponse {
  readonly intent_id: string;
  readonly placement_id: string;
  readonly expires_at: string;
}

export interface AdSsvCallbackPayload {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly network: AdNetwork;
  readonly ssv_tx_id: string;
  readonly intent_id: string;
  readonly openid?: string;
  readonly placement_id: string;
  readonly verification_alg?: string;
  readonly signature: string;
  readonly key_id?: string;
  readonly reward_currency_code?: string;
  readonly reward_amount_dec?: DecimalAmount;
  readonly target_scope?: TargetScope;
  readonly vn_day?: string;
  readonly timestamp_unix?: number;
}

export interface CachedResult<T> {
  readonly data: T;
  readonly etag?: string;
  readonly configHash?: string;
  readonly notModified: boolean;
}
