import { assertDecimalAmount } from "./decimal.ts";
import { OgsPolicyError, OgsValidationError } from "./errors.ts";
import { OgsHttpTransport } from "./http.ts";
import {
  OgsOtaClient,
  STORE_SAFE_OTA_BUNDLE_TYPES,
  type OtaApplyResult,
  type OtaBundleType,
  type OtaChannel,
  type OtaCheckRequest,
  type OtaCheckResult,
  type OtaDownloadedBundle,
  type OtaDownloadOptions,
  type OtaManifestResponse,
  type OtaMarkReadyResult,
  type OtaPlatform,
  type OtaRollbackEvent,
  type OtaTelemetryEventType,
  type OtaTelemetryRequest,
} from "./ota.ts";
import { InMemorySessionStore } from "./session.ts";
import type {
  AdIntentRequest,
  AdIntentResponse,
  AuthTokenPairResponse,
  BillingOrderResponse,
  CachedResult,
  CheckoutSheetRequest,
  CheckoutSheetResponse,
  GameManifestResponse,
  GuestLoginRequest,
  IapVerifyRequest,
  JwksDocument,
  OAuthTokenRequest,
  OgsBillingProfile,
  OgsInitConfig,
  OgsManifestPlatform,
  OgsRuntimePlatform,
  OgsSession,
  OgsSessionStore,
  PasskeyBeginResponse,
  PasskeyFinishRequest,
  PasskeySummary,
  PlayerRoleReport,
  PlayerRoleReportResponse,
  RuntimeConfigResponse,
} from "./types.ts";
import {
  filterAllowedProviders,
  validateCountryCode,
  validateGameManifestResponse,
  validateGameSlug,
  validateIdempotencyKey,
  validateTargetScope,
} from "./validators.ts";

const DEFAULT_TIMEOUT_MS = 10_000;

export class OgsCoreClient {
  readonly profile: OgsBillingProfile;
  readonly ota: OgsOtaClient;
  protected readonly config: OgsInitConfig;
  protected readonly sessionStore: OgsSessionStore;
  protected readonly transport: OgsHttpTransport;

  constructor(config: OgsInitConfig, profile: OgsBillingProfile) {
    if (!config.appId || config.appId.length > 64) {
      throw new OgsValidationError("appId must be between 1 and 64 characters.");
    }
    if (!config.version || config.version.length > 32) {
      throw new OgsValidationError("version must be between 1 and 32 characters.");
    }
    const fetchImpl = config.fetchImpl ?? globalThis.fetch?.bind(globalThis);
    if (!fetchImpl) {
      throw new OgsValidationError("A Fetch API implementation is required.");
    }
    this.profile = profile;
    this.config = config;
    this.sessionStore = config.sessionStore ?? new InMemorySessionStore();
    this.transport = new OgsHttpTransport({
      baseUrl: config.baseUrl,
      appKey: config.appKey,
      timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      fetchImpl,
      sessionStore: this.sessionStore,
    });
    this.ota = new OgsOtaClient({
      tenantId: config.tenantId,
      appId: config.appId,
      buildProfile: profile.buildProfile,
      allowedBundleTypes: profile.allowedOtaBundleTypes ?? STORE_SAFE_OTA_BUNDLE_TYPES,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      publicKeys: config.otaPublicKeys,
      defaultPublicKeyB64: config.otaDefaultPublicKeyB64,
      nativeCryptoBridge: config.otaNativeCryptoBridge,
      watchdogTimeoutMs: config.otaWatchdogTimeoutMs,
      watchdogTimer: config.otaWatchdogTimer,
      stateStorage: config.otaStateStorage,
      initialBundleVersion: config.otaInitialBundleVersion ?? config.version,
      nativeVersion: config.version,
      maxInflatedBytes: config.otaMaxInflatedBytes,
      onBootRollback: config.otaOnBootRollback,
      fetchImpl,
      transport: this.transport,
    });
  }

  getSession(): OgsSession | null {
    return this.sessionStore.get();
  }

  clearSession(): void {
    this.sessionStore.clear();
  }

  clearCache(): void {
    this.transport.clearCache();
  }

  protected resolveTenantId(override?: string): string {
    const tenantId = override ?? this.config.tenantId;
    if (!tenantId) {
      throw new OgsValidationError("tenant_id is required either in init config or request payload.");
    }
    return tenantId;
  }

  protected assertProviderAllowed(provider: string): void {
    if (!this.profile.allowedProviders.includes(provider)) {
      throw new OgsPolicyError(
        `Payment provider '${provider}' is forbidden under build profile '${this.profile.buildProfile}'.`,
      );
    }
  }

  // --- Touchpoint 1: Runtime Config & Game Manifest ---

  async fetchRuntimeConfig(options?: {
    readonly platform?: OgsRuntimePlatform;
    readonly locale?: string;
    readonly tenantHint?: string;
  }): Promise<CachedResult<RuntimeConfigResponse>> {
    const result = await this.transport.getCachedJson<RuntimeConfigResponse>({
      path: "/v1/runtime-config",
      query: {
        appId: this.config.appId,
        tenantHint: options?.tenantHint ?? this.config.tenantHint,
        platform: options?.platform ?? this.config.platform ?? "WEB",
        buildProfile: this.profile.buildProfile,
        version: this.config.version,
        locale: options?.locale ?? this.config.locale ?? "en",
      },
    });

    const filteredMethods = filterAllowedProviders(
      result.data.paymentPolicy.allowedMethods,
      this.profile.allowedProviders,
    );

    return {
      ...result,
      data: {
        ...result.data,
        paymentPolicy: {
          ...result.data.paymentPolicy,
          allowedMethods: filteredMethods,
        },
      },
    };
  }

  async fetchManifest(
    gameSlug: string,
    options?: {
      readonly tenant?: string;
      readonly locale?: string;
      readonly platform?: OgsManifestPlatform;
    },
  ): Promise<CachedResult<GameManifestResponse>> {
    const safeSlug = validateGameSlug(gameSlug);
    return this.transport.getCachedJson<GameManifestResponse>(
      {
        path: `/v1/manifest/${encodeURIComponent(safeSlug)}`,
        includeAppKey: true,
        query: {
          tenant: options?.tenant ?? this.config.tenantHint ?? this.config.tenantId,
          locale: options?.locale ?? this.config.locale ?? "en",
          platform: options?.platform ?? this.config.manifestPlatform ?? "WEB",
        },
      },
      validateGameManifestResponse,
    );
  }

  // --- Touchpoint 2: Identity / Auth / Session + Multi-Server Roles ---

  async fetchJwks(): Promise<JwksDocument> {
    return this.transport.requestJson<JwksDocument>({
      method: "GET",
      path: "/.well-known/jwks.json",
    });
  }

  async loginGuest(request: GuestLoginRequest): Promise<AuthTokenPairResponse> {
    if (request.device_id_hash.length < 16 || request.device_id_hash.length > 128) {
      throw new OgsValidationError("device_id_hash must be between 16 and 128 characters.");
    }
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/guest",
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.config.appId,
        device_id_hash: request.device_id_hash,
        locale: request.locale ?? this.config.locale,
      },
    });
    this.sessionStore.set(session);
    return session;
  }

  async loginOidc(
    provider: "apple" | "google",
    request: OAuthTokenRequest,
  ): Promise<AuthTokenPairResponse> {
    if (!request.id_token) {
      throw new OgsValidationError("id_token is required for OIDC authentication.");
    }
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: `/v1/auth/oauth/${provider}`,
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.config.appId,
        id_token: request.id_token,
        nonce: request.nonce,
        display_name: request.display_name,
      },
    });
    this.sessionStore.set(session);
    return session;
  }

  async passkeyRegisterBegin(label?: string): Promise<PasskeyBeginResponse> {
    return this.transport.requestJson<PasskeyBeginResponse>({
      method: "POST",
      path: "/v1/auth/passkey/register/begin",
      auth: true,
      body: label !== undefined ? { label } : {},
    });
  }

  async passkeyRegisterFinish(request: PasskeyFinishRequest): Promise<PasskeySummary> {
    return this.transport.requestJson<PasskeySummary>({
      method: "POST",
      path: "/v1/auth/passkey/register/finish",
      auth: true,
      body: {
        ...request,
        tenant_id: request.tenant_id ?? this.config.tenantId,
        app_id: request.app_id ?? this.config.appId,
      },
    });
  }

  async passkeyLoginBegin(username?: string): Promise<PasskeyBeginResponse> {
    return this.transport.requestJson<PasskeyBeginResponse>({
      method: "POST",
      path: "/v1/auth/passkey/login/begin",
      body: {
        tenant_id: this.resolveTenantId(),
        app_id: this.config.appId,
        ...(username ? { username } : {}),
      },
    });
  }

  async passkeyLoginFinish(request: PasskeyFinishRequest): Promise<AuthTokenPairResponse> {
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/passkey/login/finish",
      body: {
        ...request,
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.config.appId,
      },
    });
    this.sessionStore.set(session);
    return session;
  }

  async listPasskeys(): Promise<{ readonly passkeys: readonly PasskeySummary[] }> {
    return this.transport.requestJson<{ readonly passkeys: readonly PasskeySummary[] }>({
      method: "GET",
      path: "/v1/auth/passkeys",
      auth: true,
    });
  }

  async deletePasskey(credentialId: string): Promise<{ readonly deleted: boolean }> {
    if (credentialId.length < 8) {
      throw new OgsValidationError("credential_id must be at least 8 characters.");
    }
    return this.transport.requestJson<{ readonly deleted: boolean }>({
      method: "DELETE",
      path: `/v1/auth/passkeys/${encodeURIComponent(credentialId)}`,
      auth: true,
    });
  }

  async refreshToken(refreshTokenOverride?: string): Promise<AuthTokenPairResponse> {
    const token = refreshTokenOverride ?? this.sessionStore.get()?.refresh_token;
    if (!token || token.length < 16) {
      throw new OgsValidationError("A valid refresh_token (>= 16 chars) is required.");
    }
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/refresh",
      body: { refresh_token: token },
    });
    this.sessionStore.set(session);
    return session;
  }

  async upsertPlayerRole(report: PlayerRoleReport): Promise<PlayerRoleReportResponse> {
    if (!Number.isInteger(report.role_level) || report.role_level < 0) {
      throw new OgsValidationError("role_level must be a non-negative integer.");
    }
    return this.transport.requestJson<PlayerRoleReportResponse>({
      method: "POST",
      path: "/v1/player/role",
      auth: true,
      body: {
        app_id: report.app_id ?? this.config.appId,
        server_id: report.server_id,
        server_name: report.server_name,
        role_id: report.role_id,
        role_name: report.role_name,
        role_level: report.role_level,
        ...(report.vip_level !== undefined ? { vip_level: report.vip_level } : {}),
      },
    });
  }

  // --- Touchpoint 3: Store Billing / Policy-Filtered Checkout Sheet & IAP Verification ---

  async getCheckoutSheet(request: CheckoutSheetRequest): Promise<CheckoutSheetResponse> {
    validateCountryCode(request.country_code);
    validateTargetScope(request.target_scope);
    const sheet = await this.transport.requestJson<CheckoutSheetResponse>({
      method: "POST",
      path: "/v1/billing/checkout-sheet",
      auth: true,
      body: {
        sku_id: request.sku_id,
        build_profile: this.profile.buildProfile,
        country_code: request.country_code,
        ...(request.target_scope ? { target_scope: request.target_scope } : {}),
      },
    });
    assertDecimalAmount(sheet.price_dec, "price_dec");
    const allowedSet = new Set(this.profile.allowedProviders);
    return {
      ...sheet,
      methods: sheet.methods.filter((m) => allowedSet.has(m.provider)),
    };
  }

  async verifyIap(
    request: IapVerifyRequest,
    idempotencyKey: string,
  ): Promise<BillingOrderResponse> {
    this.assertProviderAllowed(request.provider);
    validateIdempotencyKey(idempotencyKey);
    validateTargetScope(request.target_scope);
    const order = await this.transport.requestJson<BillingOrderResponse>({
      method: "POST",
      path: "/v1/billing/iap/verify",
      auth: true,
      idempotencyKey,
      body: request,
    });
    assertDecimalAmount(order.gross_fiat_dec, "gross_fiat_dec");
    return order;
  }

  // --- Touchpoint 4: Rewarded Ads SSV Intent ---

  async createAdIntent(request: AdIntentRequest): Promise<AdIntentResponse> {
    if (!request.placement_id) {
      throw new OgsValidationError("placement_id is required.");
    }
    validateTargetScope(request.target_scope);
    return this.transport.requestJson<AdIntentResponse>({
      method: "POST",
      path: "/v1/ads/intents",
      auth: true,
      body: request,
    });
  }
}

function parseRecordInput(
  raw: unknown,
  label: string,
): Record<string, unknown> {
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      throw new OgsValidationError(`Invalid JSON string for ${label}.`);
    }
    throw new OgsValidationError(`${label} JSON must decode to an object.`);
  }
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  throw new OgsValidationError(`${label} must be an object or JSON string.`);
}

function pickField<T>(
  rec: Record<string, unknown>,
  keys: readonly string[],
): T | undefined {
  for (let i = 0; i < keys.length; i++) {
    const val = rec[keys[i]];
    if (val !== undefined && val !== null && val !== "") {
      return val as T;
    }
  }
  return undefined;
}

function pickBoolField(
  rec: Record<string, unknown>,
  keys: readonly string[],
): boolean | undefined {
  for (let i = 0; i < keys.length; i++) {
    const val = rec[keys[i]];
    if (typeof val === "boolean") {
      return val;
    }
  }
  return undefined;
}

/**
 * Normalizes camelCase, snake_case, or Unity PascalCase (JsonUtility) init options
 * into a canonical OgsInitConfig.
 */
export function normalizeInitConfig(
  raw: OgsInitConfig | Record<string, unknown> | string,
): OgsInitConfig {
  const rec = parseRecordInput(raw, "initConfig");
  const baseUrl = pickField<string>(rec, ["baseUrl", "base_url", "BaseUrl"]);
  const appId = pickField<string>(rec, ["appId", "app_id", "AppId"]);
  const version = pickField<string>(rec, ["version", "Version"]);

  if (!baseUrl) {
    throw new OgsValidationError("initConfig missing baseUrl.");
  }
  if (!appId) {
    throw new OgsValidationError("initConfig missing appId.");
  }
  if (!version) {
    throw new OgsValidationError("initConfig missing version.");
  }

  return {
    baseUrl,
    appId,
    appKey: pickField<string>(rec, ["appKey", "app_key", "AppKey"]),
    tenantId: pickField<string>(rec, ["tenantId", "tenant_id", "TenantId"]),
    tenantHint: pickField<string>(rec, ["tenantHint", "tenant_hint", "TenantHint"]),
    locale: pickField<string>(rec, ["locale", "Locale"]),
    version,
    platform: pickField<OgsRuntimePlatform>(rec, ["platform", "Platform"]),
    manifestPlatform: pickField<OgsManifestPlatform>(rec, [
      "manifestPlatform",
      "manifest_platform",
      "ManifestPlatform",
    ]),
    timeoutMs: pickField<number>(rec, ["timeoutMs", "timeout_ms", "TimeoutMs"]),
    allowInsecureLocalhost: pickBoolField(rec, [
      "allowInsecureLocalhost",
      "allow_insecure_localhost",
      "AllowInsecureLocalhost",
    ]),
    fetchImpl: pickField<OgsInitConfig["fetchImpl"]>(rec, ["fetchImpl", "fetch_impl"]),
    sessionStore: pickField<OgsSessionStore>(rec, ["sessionStore", "session_store"]),
    otaPublicKeys: pickField<Readonly<Record<string, string>>>(rec, [
      "otaPublicKeys",
      "ota_public_keys",
      "OtaPublicKeys",
    ]),
    otaDefaultPublicKeyB64: pickField<string>(rec, [
      "otaDefaultPublicKeyB64",
      "ota_default_public_key_b64",
      "OtaDefaultPublicKeyB64",
    ]),
    otaWatchdogTimeoutMs: pickField<number>(rec, [
      "otaWatchdogTimeoutMs",
      "ota_watchdog_timeout_ms",
      "OtaWatchdogTimeoutMs",
    ]),
    otaWatchdogTimer: pickField<OgsInitConfig["otaWatchdogTimer"]>(rec, [
      "otaWatchdogTimer",
      "ota_watchdog_timer",
    ]),
    otaStateStorage: pickField<OgsInitConfig["otaStateStorage"]>(rec, [
      "otaStateStorage",
      "ota_state_storage",
    ]),
    otaNativeCryptoBridge: pickField<OgsInitConfig["otaNativeCryptoBridge"]>(rec, [
      "otaNativeCryptoBridge",
      "ota_native_crypto_bridge",
    ]),
    otaInitialBundleVersion: pickField<string>(rec, [
      "otaInitialBundleVersion",
      "ota_initial_bundle_version",
      "OtaInitialBundleVersion",
    ]),
    otaMaxInflatedBytes: pickField<number>(rec, [
      "otaMaxInflatedBytes",
      "ota_max_inflated_bytes",
      "OtaMaxInflatedBytes",
    ]),
    otaOnBootRollback: pickField<OgsInitConfig["otaOnBootRollback"]>(rec, [
      "otaOnBootRollback",
      "ota_on_boot_rollback",
    ]),
  };
}

/**
 * Normalizes snake_case (Unity WebGL JSON / REST) or camelCase OTA check requests.
 */
export function normalizeOtaCheckRequest(
  raw: OtaCheckRequest | Record<string, unknown> | string,
): OtaCheckRequest {
  const rec = parseRecordInput(raw, "otaCheckRequest");
  const platform = pickField<OtaPlatform>(rec, ["platform", "Platform"]);
  const channel = pickField<OtaChannel>(rec, ["channel", "Channel"]);
  const bundleType = pickField<OtaBundleType>(rec, [
    "bundleType",
    "bundle_type",
    "BundleType",
  ]);
  const nativeVersion = pickField<string>(rec, [
    "nativeVersion",
    "native_version",
    "NativeVersion",
  ]);
  const bundleVersion = pickField<string>(rec, [
    "bundleVersion",
    "bundle_version",
    "BundleVersion",
  ]);

  if (!platform || !channel || !bundleType || !nativeVersion || !bundleVersion) {
    throw new OgsValidationError(
      "OTA checkForUpdate request requires platform, channel, bundleType/bundle_type, nativeVersion/native_version, and bundleVersion/bundle_version.",
    );
  }

  return {
    tenantId: pickField<string>(rec, ["tenantId", "tenant_id", "TenantId"]),
    appId: pickField<string>(rec, ["appId", "app_id", "AppId"]),
    platform,
    channel,
    bundleType,
    nativeVersion,
    bundleVersion,
    deviceId: pickField<string>(rec, ["deviceId", "device_id", "DeviceId"]),
    openid: pickField<string>(rec, ["openid", "openId", "OpenId"]),
    deviceIdHash: pickField<string>(rec, [
      "deviceIdHash",
      "device_id_hash",
      "DeviceIdHash",
    ]),
    compatMode: pickField<"canonical" | "legacy_mobile">(rec, ["compatMode", "compat_mode"]),
    requireSignature: pickBoolField(rec, ["requireSignature", "require_signature"]),
    keyIdFallback: pickField<string>(rec, ["keyIdFallback", "key_id_fallback"]),
  };
}

/**
 * Normalizes camelCase or snake_case OTA telemetry payloads.
 */
export function normalizeOtaTelemetryRequest(
  raw: OtaTelemetryRequest | Record<string, unknown> | string,
): OtaTelemetryRequest {
  const rec = parseRecordInput(raw, "otaTelemetry");
  const tenant_id = pickField<string>(rec, ["tenant_id", "tenantId"]);
  const app_id = pickField<string>(rec, ["app_id", "appId"]);
  const platform = pickField<OtaPlatform>(rec, ["platform"]);
  const channel = pickField<OtaChannel>(rec, ["channel"]);
  const bundle_type = pickField<OtaBundleType>(rec, ["bundle_type", "bundleType"]);
  const build_profile = pickField<string>(rec, ["build_profile", "buildProfile"]);
  const current_version = pickField<string>(rec, ["current_version", "currentVersion"]);
  const native_version = pickField<string>(rec, ["native_version", "nativeVersion"]);
  const event = pickField<OtaTelemetryEventType>(rec, ["event"]);

  if (
    !tenant_id ||
    !app_id ||
    !platform ||
    !channel ||
    !bundle_type ||
    !build_profile ||
    !current_version ||
    !native_version ||
    !event
  ) {
    throw new OgsValidationError("OTA telemetry payload missing required fields.");
  }

  const watchdogRaw = rec.watchdog_elapsed_ms ?? rec.watchdogElapsedMs;
  return {
    tenant_id,
    app_id,
    platform,
    channel,
    bundle_type,
    build_profile,
    release_id: pickField<string>(rec, ["release_id", "releaseId"]),
    current_version,
    target_version: pickField<string>(rec, ["target_version", "targetVersion"]),
    native_version,
    event,
    error_code: pickField<string>(rec, ["error_code", "errorCode"]),
    rollback_reason: pickField<string>(rec, ["rollback_reason", "rollbackReason"]),
    watchdog_elapsed_ms: typeof watchdogRaw === "number" ? watchdogRaw : undefined,
    device_id_hash: pickField<string>(rec, ["device_id_hash", "deviceIdHash"]),
  };
}

function normalizeTargetScopeInput(raw: unknown): TargetScope | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  const rec = parseRecordInput(raw, "target_scope");
  const server_id = pickField<string>(rec, ["server_id", "serverId"]);
  const role_id = pickField<string>(rec, ["role_id", "roleId"]);
  const content_ref = pickField<string>(rec, ["content_ref", "contentRef"]);
  if (!server_id && !role_id && !content_ref) {
    return undefined;
  }
  return {
    ...(server_id ? { server_id } : {}),
    ...(role_id ? { role_id } : {}),
    ...(content_ref ? { content_ref } : {}),
  };
}

export type BridgeOtaCheckResult =
  | { readonly status: "UP_TO_DATE" }
  | {
      readonly status: "FORCE_STORE_UPDATE";
      readonly manifest: OtaManifestResponse;
      readonly storeUrl: string;
      readonly store_url: string;
      readonly signatureVerified: boolean;
      readonly signature_verified: boolean;
    }
  | {
      readonly status: "UPDATE_AVAILABLE";
      readonly manifest: OtaManifestResponse;
      readonly signatureVerified: boolean;
      readonly signature_verified: boolean;
    };

export interface OgsGlobalOtaBridge {
  checkForUpdate(
    request: OtaCheckRequest | Record<string, unknown> | string,
  ): Promise<BridgeOtaCheckResult>;
  downloadBundle(
    manifest: OtaManifestResponse,
    options?: OtaDownloadOptions,
  ): Promise<OtaDownloadedBundle>;
  downloadUpdate(
    manifest: OtaManifestResponse,
    options?: OtaDownloadOptions,
  ): Promise<OtaDownloadedBundle>;
  applyUpdate(
    manifest: OtaManifestResponse,
    bundleData: Uint8Array,
    applyFn: (manifest: OtaManifestResponse, data: Uint8Array) => Promise<void> | void,
    options?: {
      readonly onRollback?: (event: OtaRollbackEvent) => Promise<void> | void;
      readonly deviceIdHash?: string;
      readonly requireSignature?: boolean;
    },
  ): Promise<OtaApplyResult>;
  applyDeferredUpdateIfReady(): Promise<OtaApplyResult | null>;
  markReady(): Promise<OtaMarkReadyResult | false>;
  setApplyBlocked(blocked: boolean | number): void;
  isApplyBlocked(): boolean;
  hasDeferredUpdate(): boolean;
  reportTelemetry(
    event: OtaTelemetryRequest | Record<string, unknown> | string,
  ): Promise<{ readonly accepted: boolean }>;
}

/**
 * Global window.OGSDK / Unity WebGL async bridge surface with real init(config)
 * and snake_case <-> camelCase request/response normalization.
 * Strictly contains only store-safe core methods; non-store profiles extend it outside STORE_SAFE.
 */
export interface OgsGlobalBridge<T extends OgsCoreClient = OgsCoreClient> {
  init(
    config: OgsInitConfig | Record<string, unknown> | string,
    buildProfile?: string,
  ): T;
  getClient(): T;
  isInitialized(): boolean;
  getSession(): OgsSession | null;
  clearSession(): void;
  clearCache(): void;
  fetchRuntimeConfig(
    optionsOrLocale?:
      | string
      | {
          readonly platform?: OgsRuntimePlatform;
          readonly locale?: string;
          readonly tenantHint?: string;
          readonly tenant_hint?: string;
        },
  ): Promise<CachedResult<RuntimeConfigResponse>>;
  fetchManifest(
    gameSlug: string,
    optionsOrLocale?:
      | string
      | {
          readonly tenant?: string;
          readonly locale?: string;
          readonly platform?: OgsManifestPlatform;
        },
  ): Promise<CachedResult<GameManifestResponse>>;
  fetchJwks(): Promise<JwksDocument>;
  loginGuest(
    requestOrDeviceIdHash: GuestLoginRequest | Record<string, unknown> | string,
    locale?: string,
  ): Promise<AuthTokenPairResponse>;
  loginOidc(
    provider: "apple" | "google",
    requestOrIdToken: OAuthTokenRequest | Record<string, unknown> | string,
    nonce?: string,
  ): Promise<AuthTokenPairResponse>;
  passkeyRegisterBegin(label?: string): Promise<PasskeyBeginResponse>;
  passkeyRegisterFinish(
    request: PasskeyFinishRequest | Record<string, unknown> | string,
  ): Promise<PasskeySummary>;
  passkeyLoginBegin(username?: string): Promise<PasskeyBeginResponse>;
  passkeyLoginFinish(
    request: PasskeyFinishRequest | Record<string, unknown> | string,
  ): Promise<AuthTokenPairResponse>;
  listPasskeys(): Promise<{ readonly passkeys: readonly PasskeySummary[] }>;
  deletePasskey(credentialId: string): Promise<{ readonly deleted: boolean }>;
  refreshToken(refreshTokenOverride?: string): Promise<AuthTokenPairResponse>;
  upsertPlayerRole(
    report: PlayerRoleReport | Record<string, unknown> | string,
  ): Promise<PlayerRoleReportResponse>;
  getCheckoutSheet(
    request: CheckoutSheetRequest | Record<string, unknown> | string,
  ): Promise<CheckoutSheetResponse>;
  verifyIap(
    request: IapVerifyRequest | Record<string, unknown> | string,
    idempotencyKey: string,
  ): Promise<BillingOrderResponse>;
  createAdIntent(
    request: AdIntentRequest | Record<string, unknown> | string,
  ): Promise<AdIntentResponse>;
  invokeProfileMethod(
    methodName: string,
    payload: unknown,
    idempotencyKey?: string,
  ): Promise<unknown>;
  readonly ota: OgsGlobalOtaBridge;
}

/**
 * Creates a global OGSDK bridge object exposing init(config) and normalized async methods
 * for browser UMD consumers and Unity WebGL .jslib async callback bridges.
 */
export function createCoreGlobalOgsBridge<T extends OgsCoreClient>(
  factory: (config: OgsInitConfig, buildProfile?: string) => T,
  expectedProfile?: string,
): OgsGlobalBridge<T> {
  let activeClient: T | null = null;

  const requireClient = (): T => {
    if (!activeClient) {
      throw new OgsValidationError("OGSDK has not been initialized. Call OGSDK.init(config) first.");
    }
    return activeClient;
  };

  const otaBridge: OgsGlobalOtaBridge = {
    async checkForUpdate(request): Promise<BridgeOtaCheckResult> {
      const normalized = normalizeOtaCheckRequest(request);
      const res: OtaCheckResult = await requireClient().ota.checkForUpdate(normalized);
      if (res.status === "FORCE_STORE_UPDATE") {
        const verified = Boolean(res.signatureVerified);
        return {
          status: "FORCE_STORE_UPDATE",
          manifest: res.manifest,
          storeUrl: res.storeUrl,
          store_url: res.storeUrl,
          signatureVerified: verified,
          signature_verified: verified,
        };
      }
      if (res.status === "UPDATE_AVAILABLE") {
        return {
          status: "UPDATE_AVAILABLE",
          manifest: res.manifest,
          signatureVerified: res.signatureVerified,
          signature_verified: res.signatureVerified,
        };
      }
      return res;
    },
    downloadBundle(manifest, options) {
      return requireClient().ota.downloadBundle(manifest, options);
    },
    downloadUpdate(manifest, options) {
      return requireClient().ota.downloadUpdate(manifest, options);
    },
    applyUpdate(manifest, bundleData, applyFn, options) {
      return requireClient().ota.applyUpdate(manifest, bundleData, applyFn, options);
    },
    applyDeferredUpdateIfReady() {
      return requireClient().ota.applyDeferredUpdateIfReady();
    },
    markReady() {
      return requireClient().ota.markReady();
    },
    setApplyBlocked(blocked) {
      requireClient().ota.setApplyBlocked(Boolean(blocked));
    },
    isApplyBlocked() {
      return requireClient().ota.isApplyBlocked();
    },
    hasDeferredUpdate() {
      return requireClient().ota.hasDeferredUpdate();
    },
    reportTelemetry(event) {
      return requireClient().ota.reportTelemetry(normalizeOtaTelemetryRequest(event));
    },
  };

  return {
    init(config, buildProfile): T {
      const normalized = normalizeInitConfig(config);
      if (
        expectedProfile &&
        buildProfile &&
        buildProfile.length > 0 &&
        buildProfile !== expectedProfile
      ) {
        throw new OgsPolicyError(
          `Requested buildProfile '${buildProfile}' is forbidden in '${expectedProfile}' build.`,
        );
      }
      activeClient = factory(normalized, buildProfile);
      return activeClient;
    },
    getClient(): T {
      return requireClient();
    },
    isInitialized(): boolean {
      return activeClient !== null;
    },
    getSession() {
      return requireClient().getSession();
    },
    clearSession() {
      requireClient().clearSession();
    },
    clearCache() {
      requireClient().clearCache();
    },
    fetchRuntimeConfig(optionsOrLocale) {
      if (typeof optionsOrLocale === "string") {
        return requireClient().fetchRuntimeConfig({ locale: optionsOrLocale });
      }
      if (!optionsOrLocale) {
        return requireClient().fetchRuntimeConfig();
      }
      return requireClient().fetchRuntimeConfig({
        platform: optionsOrLocale.platform,
        locale: optionsOrLocale.locale,
        tenantHint: optionsOrLocale.tenantHint ?? optionsOrLocale.tenant_hint,
      });
    },
    fetchManifest(gameSlug, optionsOrLocale) {
      if (typeof optionsOrLocale === "string") {
        return requireClient().fetchManifest(gameSlug, { locale: optionsOrLocale });
      }
      return requireClient().fetchManifest(gameSlug, optionsOrLocale);
    },
    fetchJwks() {
      return requireClient().fetchJwks();
    },
    loginGuest(requestOrDeviceIdHash, locale) {
      if (typeof requestOrDeviceIdHash === "string" && !requestOrDeviceIdHash.trim().startsWith("{")) {
        return requireClient().loginGuest({
          device_id_hash: requestOrDeviceIdHash,
          locale,
        });
      }
      const rec = parseRecordInput(requestOrDeviceIdHash, "loginGuest");
      return requireClient().loginGuest({
        tenant_id: pickField<string>(rec, ["tenant_id", "tenantId"]),
        app_id: pickField<string>(rec, ["app_id", "appId"]),
        device_id_hash:
          pickField<string>(rec, ["device_id_hash", "deviceIdHash"]) ?? "",
        locale: pickField<string>(rec, ["locale"]) ?? locale,
      });
    },
    loginOidc(provider, requestOrIdToken, nonce) {
      if (typeof requestOrIdToken === "string" && !requestOrIdToken.trim().startsWith("{")) {
        return requireClient().loginOidc(provider, {
          id_token: requestOrIdToken,
          nonce,
        });
      }
      const rec = parseRecordInput(requestOrIdToken, "loginOidc");
      return requireClient().loginOidc(provider, {
        tenant_id: pickField<string>(rec, ["tenant_id", "tenantId"]),
        app_id: pickField<string>(rec, ["app_id", "appId"]),
        id_token: pickField<string>(rec, ["id_token", "idToken"]) ?? "",
        nonce: pickField<string>(rec, ["nonce"]) ?? nonce,
        display_name: pickField<string>(rec, ["display_name", "displayName"]),
      });
    },
    passkeyRegisterBegin(label) {
      return requireClient().passkeyRegisterBegin(label);
    },
    passkeyRegisterFinish(request) {
      const rec = parseRecordInput(request, "passkeyRegisterFinish");
      return requireClient().passkeyRegisterFinish({
        challenge_id: pickField<string>(rec, ["challenge_id", "challengeId"]) ?? "",
        tenant_id: pickField<string>(rec, ["tenant_id", "tenantId"]),
        app_id: pickField<string>(rec, ["app_id", "appId"]),
        label: pickField<string>(rec, ["label"]),
        credential: (rec.credential as Readonly<Record<string, unknown>>) ?? {},
      });
    },
    passkeyLoginBegin(username) {
      return requireClient().passkeyLoginBegin(username);
    },
    passkeyLoginFinish(request) {
      const rec = parseRecordInput(request, "passkeyLoginFinish");
      return requireClient().passkeyLoginFinish({
        challenge_id: pickField<string>(rec, ["challenge_id", "challengeId"]) ?? "",
        tenant_id: pickField<string>(rec, ["tenant_id", "tenantId"]),
        app_id: pickField<string>(rec, ["app_id", "appId"]),
        label: pickField<string>(rec, ["label"]),
        credential: (rec.credential as Readonly<Record<string, unknown>>) ?? {},
      });
    },
    listPasskeys() {
      return requireClient().listPasskeys();
    },
    deletePasskey(credentialId) {
      return requireClient().deletePasskey(credentialId);
    },
    refreshToken(refreshTokenOverride) {
      return requireClient().refreshToken(refreshTokenOverride);
    },
    upsertPlayerRole(report) {
      const rec = parseRecordInput(report, "upsertPlayerRole");
      const roleLevelRaw = rec.role_level ?? rec.roleLevel;
      const vipLevelRaw = rec.vip_level ?? rec.vipLevel;
      return requireClient().upsertPlayerRole({
        app_id: pickField<string>(rec, ["app_id", "appId"]),
        server_id: pickField<string>(rec, ["server_id", "serverId"]) ?? "",
        server_name: pickField<string>(rec, ["server_name", "serverName"]) ?? "",
        role_id: pickField<string>(rec, ["role_id", "roleId"]) ?? "",
        role_name: pickField<string>(rec, ["role_name", "roleName"]) ?? "",
        role_level: typeof roleLevelRaw === "number" ? roleLevelRaw : -1,
        ...(typeof vipLevelRaw === "number" ? { vip_level: vipLevelRaw } : {}),
      });
    },
    getCheckoutSheet(request) {
      const rec = parseRecordInput(request, "getCheckoutSheet");
      return requireClient().getCheckoutSheet({
        sku_id: pickField<string>(rec, ["sku_id", "skuId"]) ?? "",
        country_code: pickField<string>(rec, ["country_code", "countryCode"]) ?? "",
        target_scope: normalizeTargetScopeInput(rec.target_scope ?? rec.targetScope),
      });
    },
    verifyIap(request, idempotencyKey) {
      const rec = parseRecordInput(request, "verifyIap");
      return requireClient().verifyIap(
        {
          provider: pickField<IapVerifyRequest["provider"]>(rec, ["provider"]) as IapVerifyRequest["provider"],
          sku_id: pickField<string>(rec, ["sku_id", "skuId"]) ?? "",
          product_id: pickField<string>(rec, ["product_id", "productId"]) ?? "",
          signed_transaction_jws: pickField<string>(rec, [
            "signed_transaction_jws",
            "signedTransactionJws",
          ]),
          purchase_token: pickField<string>(rec, ["purchase_token", "purchaseToken"]),
          target_scope: normalizeTargetScopeInput(rec.target_scope ?? rec.targetScope),
          out_order_no: pickField<string>(rec, ["out_order_no", "outOrderNo"]),
          extras_params: pickField<string>(rec, ["extras_params", "extrasParams"]),
        },
        idempotencyKey,
      );
    },
    createAdIntent(request) {
      const rec = parseRecordInput(request, "createAdIntent");
      return requireClient().createAdIntent({
        placement_id: pickField<string>(rec, ["placement_id", "placementId"]) ?? "",
        target_scope: normalizeTargetScopeInput(rec.target_scope ?? rec.targetScope),
      });
    },
    async invokeProfileMethod(methodName): Promise<unknown> {
      const profileName = activeClient?.profile.buildProfile ?? expectedProfile ?? "CORE";
      throw new OgsPolicyError(
        `Profile method '${methodName}' is not available under build profile '${profileName}'.`,
      );
    },
    ota: otaBridge,
  };
}

/**
 * Opt-in helper to expose an instantiated client or global OGSDK bridge on window.OGSDK
 * for UMD / Unity WebGL .jslib bridges. Keeps module evaluation pure ("sideEffects": false).
 */
export function attachWindowOgsGlobal<
  T extends OgsCoreClient | OgsGlobalBridge<OgsCoreClient>,
>(
  clientOrBridge: T,
  target: Record<string, unknown> = globalThis as unknown as Record<string, unknown>,
): T {
  target.OGSDK = clientOrBridge;
  return clientOrBridge;
}
