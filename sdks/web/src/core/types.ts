import type { OtaNativeCryptoBridge } from "./ed25519.ts";
import type { OgsLobbyCacheStore } from "./lobby.ts";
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
  readonly device_id?: string;
}

export interface OgsSessionStore {
  get(): OgsSession | null;
  set(session: OgsSession): void;
  clear(): void;
}

/**
 * Safe persistent storage adapter for NON-SENSITIVE runtime config & feature flag caching only.
 * Never used to store access tokens, refresh tokens, or secrets.
 */
export interface OgsConfigCacheStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem?(key: string): void;
}

export interface OgsMaintenanceInfo {
  readonly maintenance: boolean;
  readonly configHash: string;
  readonly message?: string;
}

export interface OgsForceUpdateInfo {
  readonly minVersion: string;
  readonly storeUrl: string;
  readonly currentVersion: string;
}

export interface OgsKillSwitchInfo {
  readonly module: string;
  readonly reason: string;
}

export interface OgsLiveOpsCallbacks {
  readonly onMaintenance?: (info: OgsMaintenanceInfo) => void;
  readonly onForceUpdate?: (minVersion: string, storeUrl: string) => void;
  readonly onKillSwitch?: (module: string, reason: string) => void;
}

export interface OgsTelemetryEvent {
  readonly event: string;
  readonly timestamp_ms: number;
  readonly app_id: string;
  readonly build_profile: string;
  readonly props: Readonly<Record<string, unknown>>;
}

export interface OgsErrorReport {
  readonly code: string;
  readonly message: string;
  readonly httpStatus: number;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly timestamp_ms: number;
}

export interface OgsTelemetryConfig {
  readonly enabled?: boolean;
  readonly endpointPath?: string;
  readonly maxQueueSize?: number;
  readonly batchSize?: number;
  readonly onFlush?: (events: readonly OgsTelemetryEvent[]) => Promise<void> | void;
  readonly onError?: (report: OgsErrorReport) => void;
}

export interface EcP256PublicKeyJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  readonly x: string;
  readonly y: string;
}

export interface OgsTrustedDeviceKeyRecord {
  readonly deviceId: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  readonly publicKeyJwk: EcP256PublicKeyJwk;
}

export interface OgsTrustedDeviceKeyStore {
  get(deviceId: string): Promise<OgsTrustedDeviceKeyRecord | null>;
  put(record: OgsTrustedDeviceKeyRecord): Promise<void>;
  delete(deviceId: string): Promise<void>;
}

export interface OgsInitConfig {
  readonly baseUrl: string;
  readonly appId: string;
  readonly gameSlug?: string;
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
  readonly useCookieRefresh?: boolean;
  readonly deviceId?: string;
  readonly proactiveRefreshThresholdSec?: number;
  readonly maxSafeRetries?: number;
  readonly retryBaseDelayMs?: number;
  readonly monotonicNowMs?: () => number;
  readonly configCacheStorage?: OgsConfigCacheStorage;
  readonly liveOps?: OgsLiveOpsCallbacks;
  readonly telemetry?: OgsTelemetryConfig;
  readonly trustedDeviceKeyStore?: OgsTrustedDeviceKeyStore;
  readonly otaPublicKeys?: Readonly<Record<string, string>>;
  readonly otaDefaultPublicKeyB64?: string;
  readonly otaWatchdogTimeoutMs?: number;
  readonly otaWatchdogTimer?: OtaWatchdogTimerAdapter;
  readonly otaStateStorage?: OtaStateStorage;
  readonly otaNativeCryptoBridge?: OtaNativeCryptoBridge;
  readonly otaInitialBundleVersion?: string;
  readonly otaMaxInflatedBytes?: number;
  readonly otaOnBootRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
  readonly lobbyCacheStore?: OgsLobbyCacheStore;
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

export interface CaptchaTokenOptions {
  readonly captcha_provider?: "altcha" | "turnstile" | string;
  readonly captcha_token?: string;
  readonly device_proof?: string;
}

export interface GuestLoginRequest extends CaptchaTokenOptions {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly device_id_hash: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly locale?: string;
  readonly use_cookie?: boolean;
}

export interface OAuthTokenRequest extends CaptchaTokenOptions {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly id_token: string;
  readonly nonce?: string;
  readonly display_name?: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly use_cookie?: boolean;
}

export interface PartnerLoginParams extends CaptchaTokenOptions {
  readonly token?: string;
  readonly partnerUid?: string;
  readonly partner_uid?: string;
  readonly timestamp?: number;
  readonly nonce?: string;
  readonly signature?: string;
  readonly deviceIdHash?: string;
  readonly device_id_hash?: string;
  readonly displayName?: string;
  readonly display_name?: string;
  readonly device_id?: string;
  readonly deviceId?: string;
  readonly use_cookie?: boolean;
  readonly useCookie?: boolean;
  readonly captchaProvider?: "altcha" | "turnstile" | string;
  readonly captchaToken?: string;
  readonly deviceProof?: string;
}

export interface CoreTelegramMiniAppLoginRequest extends CaptchaTokenOptions {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly channel?: string;
  readonly init_data: string;
  readonly start_param?: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly use_cookie?: boolean;
}

export type AuthTokenPairResponse = OgsSession;

export interface SessionSummary {
  readonly family_id: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly created_at: string;
  readonly last_used_at: string;
  readonly current: boolean;
}

export interface LogoutResponse {
  readonly revoked: boolean;
}

export interface LogoutAllResponse {
  readonly revoked: boolean;
  readonly revoked_sessions: number;
  readonly session_version: number;
}

export interface AccountDeleteResponse {
  readonly deleted: boolean;
  readonly session_version: number;
}

export interface TotpEnrollResponse {
  readonly otpauth_uri: string;
  readonly secret: string;
  readonly issuer: string;
  readonly account_name: string;
  readonly digits: 6;
  readonly period: 30;
}

export interface TotpActivateResponse {
  readonly activated: boolean;
  readonly recovery_codes: readonly string[];
}

export interface TotpDisableResponse {
  readonly disabled: boolean;
}

export interface RecoveryCodesResponse {
  readonly recovery_codes: readonly string[];
}

export type StepUpMethod = "totp" | "recovery_code" | "passkey";

export interface StepUpVerifyRequest {
  readonly challenge_id: string;
  readonly method: StepUpMethod;
  readonly code?: string;
  readonly recovery_code?: string;
  readonly passkey_challenge_id?: string;
  readonly passkey_credential?: Readonly<Record<string, unknown>>;
}

export interface StepUpVerifyResponse {
  readonly step_up_token: string;
  readonly scope: string;
  readonly expires_in: number;
}

export interface TrustDeviceRequest {
  readonly device_id?: string;
  readonly public_key_jwk?: EcP256PublicKeyJwk;
  readonly device_name?: string;
  readonly platform?: string;
  readonly trust_days?: number;
}

export interface TrustedDeviceSummary {
  readonly device_id: string;
  readonly device_name?: string;
  readonly platform?: string;
  readonly trusted_until: string;
  readonly last_used_at?: string;
  readonly created_at: string;
}

export interface RevokeDeviceResponse {
  readonly revoked: boolean;
  readonly revoked_sessions: number;
}

export interface AltchaChallenge {
  readonly algorithm: "SHA-256";
  readonly challenge: string;
  readonly salt: string;
  readonly maxnumber: number;
  readonly signature: string;
  readonly risk_tier?: "low" | "medium" | "high";
  readonly expires_at?: number;
}

export interface AltchaPayload {
  readonly algorithm: "SHA-256";
  readonly challenge: string;
  readonly number: number;
  readonly salt: string;
  readonly signature: string;
}

export interface PasskeyBeginResponse {
  readonly challenge_id: string;
  readonly options: Readonly<Record<string, unknown>>;
}

export interface PasskeyFinishRequest {
  readonly challenge_id: string;
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly label?: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly use_cookie?: boolean;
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
  readonly extra_meta?: Readonly<Record<string, unknown>>;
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

// --- Wave 7A / 7B Game Services DTOs (1:1 with contracts/openapi/ogsdk-v1.yaml) ---

export type RewardType = "CURRENCY" | "ITEM";

export interface RewardItem {
  readonly type: RewardType;
  readonly currency?: string;
  readonly amount_dec?: DecimalAmount;
  readonly item_id?: string;
  readonly quantity?: number;
}

export interface PlayerBalance {
  readonly currency: string;
  readonly balance_dec: DecimalAmount;
}

export interface PlayerRoleSnapshot {
  readonly tenant_id?: string;
  readonly app_id: string;
  readonly openid?: string;
  readonly server_id: string;
  readonly server_name: string;
  readonly role_id: string;
  readonly role_name: string;
  readonly role_level: number;
  readonly vip_level?: number;
  readonly extra_meta?: Readonly<Record<string, unknown>>;
  readonly updated_at?: string;
}

export interface PlayerProfile {
  readonly openid: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly display_name: string;
  readonly avatar_url: string;
  readonly locale: string;
  readonly linked_providers: readonly string[];
  readonly mfa_enabled: boolean;
  readonly roles: readonly PlayerRoleSnapshot[];
  readonly balances: readonly PlayerBalance[];
}

export interface UpdateProfileRequest {
  readonly display_name?: string;
  readonly avatar_url?: string;
  readonly locale?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface PlayerRolesListResponse {
  readonly openid: string;
  readonly app_id: string;
  readonly roles: readonly PlayerRoleSnapshot[];
}

export interface CloudSaveSummary {
  readonly slot_key: string;
  readonly revision: number;
  readonly payload_sha256: string;
  readonly size_bytes: number;
  readonly updated_at: string;
}

export interface CloudSaveSlot {
  readonly slot_key: string;
  readonly revision: number;
  readonly payload: Readonly<Record<string, unknown>>;
  /** Verbatim raw JSON substring of `payload` from the server response, preserving integers > 2^53. */
  readonly rawPayloadJson?: string;
  readonly payload_sha256: string;
  readonly size_bytes: number;
  readonly updated_at: string;
}

export interface PutCloudSaveRequest {
  readonly expected_revision?: number;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface CatalogItemView {
  readonly offer_id: string;
  readonly sku_id?: string;
  readonly title: string;
  readonly art_slot?: string;
  readonly currency: string;
  readonly price_dec: DecimalAmount;
  readonly tags: readonly string[];
  readonly rewards: readonly RewardItem[];
  readonly max_per_user: number;
  readonly store_safe: boolean;
  readonly starts_at?: string;
  readonly expires_at?: string;
}

export interface CatalogItemsResponse {
  readonly build_profile: string;
  readonly locale: string;
  readonly items: readonly CatalogItemView[];
}

export interface CheckinDayReward {
  readonly day: number;
  readonly rewards: readonly RewardItem[];
}

export interface CheckinStatusView {
  readonly cycle_key: string;
  readonly days: readonly CheckinDayReward[];
  readonly claimed_days: readonly number[];
  readonly current_streak: number;
  readonly can_claim_today: boolean;
  readonly next_day: number;
  readonly last_claimed_at?: string;
}

export interface LiveOpsOffersResponse {
  readonly build_profile: string;
  readonly locale: string;
  readonly offers: readonly CatalogItemView[];
  readonly checkin?: CheckinStatusView;
}

export interface RewardBundle {
  readonly rewards: readonly RewardItem[];
  readonly ledger_tx_id?: string;
}

export interface ClaimCheckinResponse extends RewardBundle {
  readonly cycle_key: string;
  readonly day: number;
  readonly streak_count: number;
  readonly claimed_at: string;
}

export interface RedeemPromoResponse extends RewardBundle {
  readonly redemption_id: string;
  readonly code_prefix?: string;
  readonly redeemed_at: string;
}

export interface MailMessage {
  readonly mail_id: string;
  readonly tenant_id: string;
  readonly app_id: string;
  readonly openid: string;
  readonly title: string;
  readonly body: string;
  readonly attachments: readonly RewardItem[];
  readonly expires_at?: string;
  readonly read_at?: string;
  readonly claimed_at?: string;
  readonly claim_tx_id?: string;
  readonly settlement_state?: string;
  readonly created_at: string;
}

export interface ClaimMailResponse extends RewardBundle {
  readonly mail_id: string;
  readonly claimed_at: string;
}

export interface SubmitScoreOptions {
  readonly season_id?: string;
  readonly nonce?: string;
  readonly proof_hmac?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface SubmitScoreResponse {
  readonly board_key: string;
  readonly season_id: string;
  readonly accepted: boolean;
  readonly best_score: number;
  readonly improved: boolean;
  readonly rank: number;
}

export interface LeaderboardEntryView {
  readonly rank: number;
  readonly openid: string;
  readonly display_name: string;
  readonly score: number;
  readonly duration_sec: number;
  readonly submitted_at: string;
}

export interface LeaderboardMeView {
  readonly rank: number;
  readonly score: number;
  readonly total_players: number;
}

export interface LeaderboardResponse {
  readonly board_key: string;
  readonly season_id: string;
  readonly entries: readonly LeaderboardEntryView[];
  readonly me: LeaderboardMeView;
}

export interface AnalyticsEventInput {
  readonly name: string;
  readonly props?: Readonly<Record<string, unknown>>;
  readonly client_ts?: number;
  readonly session_id?: string;
}

export interface AnalyticsIngestResponse {
  readonly accepted: number;
}

export interface ArtManifestResult {
  readonly art: Readonly<Record<string, string>>;
  readonly manifestUrls?: ManifestUrls;
  readonly configHash: string;
  readonly etag?: string;
  readonly locale: string;
  readonly notModified: boolean;
}

export interface LocaleFontsResult {
  readonly fonts: readonly GameManifestFont[];
  readonly manifestUrl?: string;
  readonly configHash: string;
  readonly etag?: string;
  readonly locale: string;
  readonly notModified: boolean;
}

export interface I18nBundleResult {
  readonly i18n: Readonly<Record<string, string>>;
  readonly manifestUrl?: string;
  readonly configHash: string;
  readonly etag?: string;
  readonly locale: string;
  readonly notModified: boolean;
}
