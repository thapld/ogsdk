import { assertDecimalAmount } from "./decimal.ts";
import { OgsError, OgsPolicyError, OgsStepUpRequiredError, OgsValidationError } from "./errors.ts";
import {
  createAnalyticsNamespace,
  createArtNamespace,
  createCatalogNamespace,
  createFontsNamespace,
  createI18nNamespace,
  createLeaderboardsNamespace,
  createLiveOpsNamespace,
  createMailNamespace,
  createPlayersNamespace,
  createSavesNamespace,
  type GameServicesDeps,
  type OgsAdsNamespace,
  type OgsAnalyticsNamespace,
  type OgsArtNamespace,
  type OgsAuthNamespace,
  type OgsCatalogNamespace,
  type OgsConfigNamespace,
  type OgsFontsNamespace,
  type OgsI18nNamespace,
  type OgsIapNamespace,
  type OgsLeaderboardsNamespace,
  type OgsLiveOpsNamespace,
  type OgsMailNamespace,
  type OgsPlayersNamespace,
  type OgsSavesNamespace,
} from "./gameservices.ts";
import { createAssetsNamespace, type OgsAssetsNamespace } from "./assets.ts";
import { OgsHttpTransport } from "./http.ts";
import { createLobbyNamespace, type OgsLobbyNamespace } from "./lobby.ts";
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
import {
  createWebAuthnPasskeyCredential,
  getWebAuthnPasskeyAssertion,
  OgsTrustedDeviceManager,
  randomHex,
  solveAltchaChallenge,
  type WebAuthnCredentialsContainerLike,
} from "./security.ts";
import {
  CrossTabRefreshCoordinator,
  InMemorySessionStore,
  MonotonicSessionClock,
} from "./session.ts";
import { OgsTelemetryClient } from "./telemetry.ts";
import type {
  AccountDeleteResponse,
  AdIntentRequest,
  AdIntentResponse,
  AltchaChallenge,
  AltchaPayload,
  AuthTokenPairResponse,
  BillingOrderResponse,
  CachedResult,
  CaptchaTokenOptions,
  CheckoutSheetRequest,
  CheckoutSheetResponse,
  GameManifestResponse,
  GuestLoginRequest,
  IapVerifyRequest,
  JwksDocument,
  LogoutAllResponse,
  LogoutResponse,
  OAuthTokenRequest,
  OgsBillingProfile,
  OgsConfigCacheStorage,
  OgsErrorReport,
  OgsInitConfig,
  OgsMaintenanceInfo,
  OgsManifestPlatform,
  OgsRuntimePlatform,
  OgsSession,
  OgsSessionStore,
  OgsTelemetryEvent,
  PartnerLoginParams,
  PasskeyBeginResponse,
  PasskeyFinishRequest,
  PasskeySummary,
  PlayerRoleReport,
  PlayerRoleReportResponse,
  RecoveryCodesResponse,
  RevokeDeviceResponse,
  RuntimeConfigResponse,
  SessionSummary,
  StepUpVerifyRequest,
  StepUpVerifyResponse,
  TargetScope,
  TotpActivateResponse,
  TotpDisableResponse,
  TotpEnrollResponse,
  TrustDeviceRequest,
  TrustedDeviceSummary,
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
const DEFAULT_PROACTIVE_REFRESH_THRESHOLD_SEC = 60;

export class OgsCoreClient {
  readonly profile: OgsBillingProfile;
  readonly ota: OgsOtaClient;
  readonly telemetry: OgsTelemetryClient;
  readonly trustedDevice: OgsTrustedDeviceManager;
  readonly auth: OgsAuthNamespace;
  readonly players: OgsPlayersNamespace;
  readonly saves: OgsSavesNamespace;
  readonly catalog: OgsCatalogNamespace;
  readonly iap: OgsIapNamespace;
  readonly ads: OgsAdsNamespace;
  readonly liveops: OgsLiveOpsNamespace;
  readonly mail: OgsMailNamespace;
  readonly leaderboards: OgsLeaderboardsNamespace;
  readonly art: OgsArtNamespace;
  readonly fonts: OgsFontsNamespace;
  readonly i18n: OgsI18nNamespace;
  readonly analytics: OgsAnalyticsNamespace;
  readonly config: OgsConfigNamespace;
  readonly lobby: OgsLobbyNamespace;
  readonly assets: OgsAssetsNamespace;
  protected readonly initConfig: OgsInitConfig;
  protected readonly sessionStore: OgsSessionStore;
  protected readonly sessionClock: MonotonicSessionClock;
  protected readonly refreshCoordinator: CrossTabRefreshCoordinator;
  protected readonly transport: OgsHttpTransport;
  private readonly configCacheStorage?: OgsConfigCacheStorage;
  private readonly configCacheKey: string;
  private readonly proactiveRefreshThresholdSec: number;
  private cachedRuntimeConfig: RuntimeConfigResponse | null = null;
  private readonly maintenanceListeners: Array<(info: OgsMaintenanceInfo) => void> = [];
  private readonly forceUpdateListeners: Array<(minVersion: string, storeUrl: string) => void> = [];
  private readonly killSwitchListeners: Array<(module: string, reason: string) => void> = [];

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
    this.initConfig = config;
    this.sessionStore = config.sessionStore ?? new InMemorySessionStore();
    this.sessionClock = new MonotonicSessionClock(config.monotonicNowMs);
    this.proactiveRefreshThresholdSec =
      config.proactiveRefreshThresholdSec !== undefined && config.proactiveRefreshThresholdSec >= 0
        ? config.proactiveRefreshThresholdSec
        : DEFAULT_PROACTIVE_REFRESH_THRESHOLD_SEC;
    this.refreshCoordinator = new CrossTabRefreshCoordinator(config.appId, {
      onRemoteSessionCleared: () => {
        this.sessionStore.clear();
        this.sessionClock.clearSession();
      },
    });
    this.trustedDevice = new OgsTrustedDeviceManager(config.trustedDeviceKeyStore);
    this.telemetry = new OgsTelemetryClient(config.appId, profile.buildProfile, config.telemetry);
    this.configCacheStorage = config.configCacheStorage;
    this.configCacheKey = `ogs_runtime_cfg:${config.appId}:${profile.buildProfile}`;

    if (config.liveOps?.onMaintenance) {
      this.maintenanceListeners.push(config.liveOps.onMaintenance);
    }
    if (config.liveOps?.onForceUpdate) {
      this.forceUpdateListeners.push(config.liveOps.onForceUpdate);
    }
    if (config.liveOps?.onKillSwitch) {
      this.killSwitchListeners.push(config.liveOps.onKillSwitch);
    }

    this.loadCachedRuntimeConfigFromDisk();

    this.transport = new OgsHttpTransport({
      baseUrl: config.baseUrl,
      appKey: config.appKey,
      timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      fetchImpl,
      sessionStore: this.sessionStore,
      useCookieRefresh: config.useCookieRefresh,
      maxSafeRetries: config.maxSafeRetries,
      retryBaseDelayMs: config.retryBaseDelayMs,
      onServerTime: (headerValue) => this.sessionClock.observeServerTimeHeader(headerValue),
      ensureFreshSession: async () => {
        if (!this.canRefreshSession()) {
          return;
        }
        if (this.sessionClock.isExpiringSoon(this.proactiveRefreshThresholdSec)) {
          await this.refreshToken();
        }
      },
      refreshOnUnauthorized: async () => {
        if (!this.canRefreshSession()) {
          return false;
        }
        try {
          await this.refreshToken();
          return true;
        } catch {
          return false;
        }
      },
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

    const gsDeps: GameServicesDeps = {
      transport: this.transport,
      telemetry: this.telemetry,
      fetchImpl,
      buildProfile: profile.buildProfile,
      defaultLocale: config.locale ?? "en",
      defaultGameSlug: config.gameSlug ?? config.appId,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
      timeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      upsertPlayerRole: (report) => this.upsertPlayerRole(report),
      fetchManifest: (slug, opts) => this.fetchManifest(slug, opts),
      getCachedRuntimeConfig: () => this.getCachedRuntimeConfig(),
    };

    this.auth = this.createBaseAuthNamespace();
    this.players = createPlayersNamespace(gsDeps);
    this.saves = createSavesNamespace(gsDeps);
    this.catalog = createCatalogNamespace(gsDeps);
    this.iap = this.createBaseIapNamespace();
    this.ads = {
      createIntent: (req) => this.createAdIntent(req),
      createAdIntent: (req) => this.createAdIntent(req),
    };
    this.liveops = createLiveOpsNamespace(gsDeps);
    this.mail = createMailNamespace(gsDeps);
    this.leaderboards = createLeaderboardsNamespace(gsDeps);
    this.art = createArtNamespace(gsDeps);
    this.fonts = createFontsNamespace(gsDeps);
    this.i18n = createI18nNamespace(gsDeps);
    this.analytics = createAnalyticsNamespace(gsDeps);
    this.config = {
      getPublicFlags: () => this.getPublicFlags(),
      getFlagBool: (key, defaultValue) => this.getFlagBool(key, defaultValue),
      getFlagString: (key, defaultValue) => this.getFlagString(key, defaultValue),
      getFlagInt: (key, defaultValue) => this.getFlagInt(key, defaultValue),
      getCachedRuntimeConfig: () => this.getCachedRuntimeConfig(),
      fetchRuntimeConfig: (opts) => this.fetchRuntimeConfig(opts),
      onMaintenance: (listener) => this.onMaintenance(listener),
      onForceUpdate: (listener) => this.onForceUpdate(listener),
      onKillSwitch: (listener) => this.onKillSwitch(listener),
    };
    this.lobby = createLobbyNamespace({
      transport: this.transport,
      ota: this.ota,
      appId: config.appId,
      tenantId: config.tenantId,
      deviceId: config.deviceId,
      buildProfile: profile.buildProfile,
      defaultPlatform: config.platform ?? "WEB",
      defaultLocale: config.locale ?? "en",
      nativeVersion: config.version,
      getSession: () => this.getSession(),
      cacheStore: config.lobbyCacheStore,
      metadataStorage: config.otaStateStorage,
    });
    this.assets = createAssetsNamespace({
      transport: this.transport,
      fetchImpl,
      tenantId: config.tenantId,
      defaultTimeoutMs: config.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      allowInsecureLocalhost: config.allowInsecureLocalhost,
    });
  }

  protected createBaseAuthNamespace(): OgsAuthNamespace {
    return {
      getSession: () => this.getSession(),
      clearSession: () => this.clearSession(),
      fetchJwks: () => this.fetchJwks(),
      loginGuest: (req) => this.loginGuest(req),
      loginOidc: (provider, req) => this.loginOidc(provider, req),
      loginWithPartner: (partnerSlug, params) => this.loginWithPartner(partnerSlug, params),
      passkeyRegisterBegin: (label, stepUpToken) => this.passkeyRegisterBegin(label, stepUpToken),
      passkeyRegisterFinish: (req, stepUpToken) => this.passkeyRegisterFinish(req, stepUpToken),
      registerPasskeyNative: (opts) => this.registerPasskeyNative(opts),
      passkeyLoginBegin: (username) => this.passkeyLoginBegin(username),
      passkeyLoginFinish: (req) => this.passkeyLoginFinish(req),
      loginPasskeyNative: (opts) => this.loginPasskeyNative(opts),
      listPasskeys: () => this.listPasskeys(),
      deletePasskey: (credentialId, stepUpToken) => this.deletePasskey(credentialId, stepUpToken),
      refreshToken: (override, deviceId) => this.refreshToken(override, deviceId),
      logout: (override) => this.logout(override),
      logoutAll: (stepUpToken) => this.logoutAll(stepUpToken),
      deleteAccount: (opts) => this.deleteAccount(opts),
      listSessions: () => this.listSessions(),
      enrollTotp: (issuer, stepUpToken) => this.enrollTotp(issuer, stepUpToken),
      activateTotp: (code) => this.activateTotp(code),
      disableTotp: (stepUpToken) => this.disableTotp(stepUpToken),
      regenerateRecoveryCodes: (stepUpToken) => this.regenerateRecoveryCodes(stepUpToken),
      verifyStepUp: (req) => this.verifyStepUp(req),
      trustDevice: (req, stepUpToken) => this.trustDevice(req, stepUpToken),
      listDevices: () => this.listDevices(),
      revokeDevice: (deviceId, stepUpToken) => this.revokeDevice(deviceId, stepUpToken),
      signDeviceProof: (nonce, tenantId, deviceId) => this.signDeviceProof(nonce, tenantId, deviceId),
      fetchCaptchaChallenge: (action, tenantId) => this.fetchCaptchaChallenge(action, tenantId),
      solveAltchaChallenge: (challenge, opts) => this.solveAltchaChallenge(challenge, opts),
    };
  }

  protected createBaseIapNamespace(): OgsIapNamespace {
    return {
      getCheckoutSheet: (req) => this.getCheckoutSheet(req),
      verifyIap: (req, idempotencyKey) => this.verifyIap(req, idempotencyKey),
    };
  }

  getSession(): OgsSession | null {
    return this.sessionStore.get();
  }

  clearSession(): void {
    this.sessionStore.clear();
    this.sessionClock.clearSession();
    this.refreshCoordinator.notifySessionCleared();
  }

  clearCache(): void {
    this.transport.clearCache();
    this.cachedRuntimeConfig = null;
    try {
      this.configCacheStorage?.removeItem?.(this.configCacheKey);
    } catch {
      // Ignore non-critical cache eviction errors.
    }
  }

  getEstimatedServerUnixSec(): number {
    return this.sessionClock.estimatedServerUnixSec();
  }

  getEstimatedClockSkewSec(): number | null {
    return this.sessionClock.estimatedClockSkewSec();
  }

  getAccessTokenRemainingSeconds(): number | null {
    return this.sessionClock.remainingSeconds();
  }

  protected resolveBoundDeviceId(
    explicitDeviceId?: string,
    deviceProof?: string,
  ): string | undefined {
    if (explicitDeviceId && explicitDeviceId.length > 0) {
      return explicitDeviceId;
    }
    if (deviceProof && deviceProof.length > 0) {
      const parts = deviceProof.split(".");
      if (parts.length === 4 && parts[0].length > 0) {
        return parts[0];
      }
    }
    return this.initConfig.deviceId;
  }

  protected persistSession(
    session: AuthTokenPairResponse,
    boundDeviceId?: string,
  ): AuthTokenPairResponse {
    const resolvedDeviceId = boundDeviceId ?? session.device_id;
    const stored: AuthTokenPairResponse =
      resolvedDeviceId && session.device_id !== resolvedDeviceId
        ? { ...session, device_id: resolvedDeviceId }
        : session;
    this.sessionStore.set(stored);
    this.sessionClock.recordSessionIssued(stored.expires_in);
    return stored;
  }

  private canRefreshSession(): boolean {
    if (this.initConfig.useCookieRefresh) {
      return this.sessionStore.get() !== null;
    }
    const rt = this.sessionStore.get()?.refresh_token;
    return typeof rt === "string" && rt.length >= 16;
  }

  protected resolveTenantId(override?: string): string {
    const tenantId = override ?? this.initConfig.tenantId;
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

  protected buildSecurityHeaders(opts?: {
    readonly stepUpToken?: string;
    readonly captcha?: CaptchaTokenOptions;
  }): Record<string, string> | undefined {
    const headers: Record<string, string> = {};
    if (opts?.stepUpToken) {
      headers["X-OGS-Step-Up-Token"] = opts.stepUpToken;
    }
    if (opts?.captcha?.captcha_provider) {
      headers["X-OGS-Captcha-Provider"] = opts.captcha.captcha_provider;
    }
    if (opts?.captcha?.captcha_token) {
      headers["X-OGS-Captcha-Token"] = opts.captcha.captcha_token;
    }
    if (opts?.captcha?.device_proof) {
      headers["X-OGS-Device-Proof"] = opts.captcha.device_proof;
    }
    return Object.keys(headers).length > 0 ? headers : undefined;
  }

  // --- LiveOps Callbacks & Typed Feature Flags (Non-Sensitive Disk Cache) ---

  onMaintenance(listener: (info: OgsMaintenanceInfo) => void): () => void {
    this.maintenanceListeners.push(listener);
    return () => {
      const idx = this.maintenanceListeners.indexOf(listener);
      if (idx >= 0) this.maintenanceListeners.splice(idx, 1);
    };
  }

  onForceUpdate(listener: (minVersion: string, storeUrl: string) => void): () => void {
    this.forceUpdateListeners.push(listener);
    return () => {
      const idx = this.forceUpdateListeners.indexOf(listener);
      if (idx >= 0) this.forceUpdateListeners.splice(idx, 1);
    };
  }

  onKillSwitch(listener: (module: string, reason: string) => void): () => void {
    this.killSwitchListeners.push(listener);
    return () => {
      const idx = this.killSwitchListeners.indexOf(listener);
      if (idx >= 0) this.killSwitchListeners.splice(idx, 1);
    };
  }

  getCachedRuntimeConfig(): RuntimeConfigResponse | null {
    return this.cachedRuntimeConfig;
  }

  getPublicFlags(): Readonly<Record<string, boolean | string | number>> {
    return this.cachedRuntimeConfig?.featureFlags ?? {};
  }

  getFlagBool(key: string, defaultValue = false): boolean {
    const flags = this.cachedRuntimeConfig?.featureFlags;
    if (!flags || !Object.prototype.hasOwnProperty.call(flags, key)) {
      return defaultValue;
    }
    const val = flags[key];
    if (typeof val === "boolean") return val;
    if (typeof val === "string") {
      if (val.toLowerCase() === "true" || val === "1") return true;
      if (val.toLowerCase() === "false" || val === "0") return false;
    }
    if (typeof val === "number") return val !== 0;
    return defaultValue;
  }

  getFlagString(key: string, defaultValue = ""): string {
    const flags = this.cachedRuntimeConfig?.featureFlags;
    if (!flags || !Object.prototype.hasOwnProperty.call(flags, key)) {
      return defaultValue;
    }
    const val = flags[key];
    return typeof val === "string" ? val : String(val);
  }

  getFlagInt(key: string, defaultValue = 0): number {
    const flags = this.cachedRuntimeConfig?.featureFlags;
    if (!flags || !Object.prototype.hasOwnProperty.call(flags, key)) {
      return defaultValue;
    }
    const val = flags[key];
    if (typeof val === "number" && Number.isFinite(val)) {
      return Math.trunc(val);
    }
    if (typeof val === "string") {
      const parsed = Number.parseInt(val, 10);
      if (Number.isFinite(parsed)) return parsed;
    }
    return defaultValue;
  }

  private loadCachedRuntimeConfigFromDisk(): void {
    if (!this.configCacheStorage) {
      return;
    }
    try {
      const raw = this.configCacheStorage.getItem(this.configCacheKey);
      if (!raw) return;
      const parsed = JSON.parse(raw) as RuntimeConfigResponse;
      if (parsed && typeof parsed === "object" && typeof parsed.configHash === "string") {
        this.cachedRuntimeConfig = parsed;
      }
    } catch {
      // Ignore corrupt non-sensitive cache cleanly.
    }
  }

  private saveRuntimeConfigAndNotifyLiveOps(cfg: RuntimeConfigResponse): void {
    this.cachedRuntimeConfig = cfg;
    if (this.configCacheStorage) {
      try {
        this.configCacheStorage.setItem(this.configCacheKey, JSON.stringify(cfg));
      } catch {
        // Ignore storage quota errors cleanly.
      }
    }

    if (cfg.maintenance) {
      const info: OgsMaintenanceInfo = {
        maintenance: true,
        configHash: cfg.configHash,
        message:
          typeof cfg.featureFlags.maintenance_message === "string"
            ? cfg.featureFlags.maintenance_message
            : undefined,
      };
      for (let i = 0; i < this.maintenanceListeners.length; i++) {
        this.maintenanceListeners[i](info);
      }
    }

    if (cfg.forceUpdate) {
      const storeUrl =
        typeof cfg.featureFlags.store_url === "string" ? cfg.featureFlags.store_url : "";
      for (let i = 0; i < this.forceUpdateListeners.length; i++) {
        this.forceUpdateListeners[i](cfg.minVersion, storeUrl);
      }
    }

    const flags = cfg.featureFlags ?? {};
    for (const [k, v] of Object.entries(flags)) {
      if (k.startsWith("kill_switch.") && (v === true || v === "true" || v === 1)) {
        const mod = k.slice("kill_switch.".length);
        const reasonKey = `kill_switch_reason.${mod}`;
        const reason =
          typeof flags[reasonKey] === "string" ? String(flags[reasonKey]) : "remote_kill_switch";
        for (let i = 0; i < this.killSwitchListeners.length; i++) {
          this.killSwitchListeners[i](mod, reason);
        }
      }
    }
  }

  // --- Lightweight Telemetry & Error Hooks ---

  track(event: string, props?: Readonly<Record<string, unknown>>): OgsTelemetryEvent | null {
    return this.telemetry.track(event, props);
  }

  flushTelemetry(): Promise<readonly OgsTelemetryEvent[]> {
    return this.telemetry.flush();
  }

  onError(listener: (report: OgsErrorReport) => void): () => void {
    return this.telemetry.onError(listener);
  }

  reportError(error: unknown, context?: Readonly<Record<string, unknown>>): OgsErrorReport {
    return this.telemetry.reportError(error, context);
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
        appId: this.initConfig.appId,
        tenantHint: options?.tenantHint ?? this.initConfig.tenantHint,
        platform: options?.platform ?? this.initConfig.platform ?? "WEB",
        buildProfile: this.profile.buildProfile,
        version: this.initConfig.version,
        locale: options?.locale ?? this.initConfig.locale ?? "en",
      },
    });

    const filteredMethods = filterAllowedProviders(
      result.data.paymentPolicy.allowedMethods,
      this.profile.allowedProviders,
    );

    const resolvedData: RuntimeConfigResponse = {
      ...result.data,
      paymentPolicy: {
        ...result.data.paymentPolicy,
        allowedMethods: filteredMethods,
      },
    };

    this.saveRuntimeConfigAndNotifyLiveOps(resolvedData);

    return {
      ...result,
      data: resolvedData,
    };
  }

  async fetchManifest(
    gameSlug: string,
    options?: {
      readonly tenant?: string;
      readonly locale?: string;
      readonly platform?: OgsManifestPlatform;
      readonly cachedETag?: string;
    },
  ): Promise<CachedResult<GameManifestResponse>> {
    const safeSlug = validateGameSlug(gameSlug);
    return this.transport.getCachedJson<GameManifestResponse>(
      {
        path: `/v1/manifest/${encodeURIComponent(safeSlug)}`,
        includeAppKey: true,
        query: {
          tenant: options?.tenant ?? this.initConfig.tenantHint ?? this.initConfig.tenantId,
          appId: this.initConfig.appId,
          buildProfile: this.profile.buildProfile,
          locale: options?.locale ?? this.initConfig.locale ?? "en",
          platform: options?.platform ?? this.initConfig.manifestPlatform ?? "WEB",
        },
        extraHeaders: options?.cachedETag ? { "If-None-Match": options.cachedETag } : undefined,
      },
      validateGameManifestResponse,
    );
  }

  /**
   * Canonical alias matching GET /v1/manifest/{gameSlug} with If-None-Match ETag caching.
   */
  fetchGameManifest(
    gameSlug: string,
    cachedETagOrOptions?:
      | string
      | {
          readonly tenant?: string;
          readonly locale?: string;
          readonly platform?: OgsManifestPlatform;
          readonly cachedETag?: string;
        },
  ): Promise<CachedResult<GameManifestResponse>> {
    if (typeof cachedETagOrOptions === "string") {
      return this.fetchManifest(gameSlug, { cachedETag: cachedETagOrOptions });
    }
    return this.fetchManifest(gameSlug, cachedETagOrOptions);
  }

  // --- Touchpoint 2: Identity / Auth / Session Security + Multi-Server Roles ---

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
    const useCookie = request.use_cookie ?? this.initConfig.useCookieRefresh ?? false;
    const boundDeviceId = this.resolveBoundDeviceId(request.device_id, request.device_proof);
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/guest",
      includeCredentials: useCookie,
      extraHeaders: this.buildSecurityHeaders({ captcha: request }),
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        device_id_hash: request.device_id_hash,
        ...(boundDeviceId ? { device_id: boundDeviceId } : {}),
        ...(request.platform ?? this.initConfig.platform
          ? { platform: request.platform ?? this.initConfig.platform }
          : {}),
        locale: request.locale ?? this.initConfig.locale,
        ...(useCookie ? { use_cookie: true } : {}),
        ...(request.captcha_provider ? { captcha_provider: request.captcha_provider } : {}),
        ...(request.captcha_token ? { captcha_token: request.captcha_token } : {}),
      },
    });
    return this.persistSession(session, boundDeviceId);
  }

  async loginOidc(
    provider: "apple" | "google",
    request: OAuthTokenRequest,
  ): Promise<AuthTokenPairResponse> {
    if (!request.id_token) {
      throw new OgsValidationError("id_token is required for OIDC authentication.");
    }
    const useCookie = request.use_cookie ?? this.initConfig.useCookieRefresh ?? false;
    const boundDeviceId = this.resolveBoundDeviceId(request.device_id, request.device_proof);
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: `/v1/auth/oauth/${provider}`,
      includeCredentials: useCookie,
      extraHeaders: this.buildSecurityHeaders({ captcha: request }),
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        id_token: request.id_token,
        nonce: request.nonce,
        display_name: request.display_name,
        ...(boundDeviceId ? { device_id: boundDeviceId } : {}),
        ...(request.platform ?? this.initConfig.platform
          ? { platform: request.platform ?? this.initConfig.platform }
          : {}),
        ...(useCookie ? { use_cookie: true } : {}),
      },
    });
    return this.persistSession(session, boundDeviceId);
  }

  async loginWithPartner(
    partnerSlug: string,
    params: PartnerLoginParams,
  ): Promise<AuthTokenPairResponse> {
    const slug = typeof partnerSlug === "string" ? partnerSlug.trim() : "";
    if (!/^[a-z0-9_-]{2,48}$/.test(slug)) {
      throw new OgsValidationError("partnerSlug must match ^[a-z0-9_-]{2,48}$.");
    }
    const captchaProvider = params.captcha_provider ?? params.captchaProvider;
    const captchaToken = params.captcha_token ?? params.captchaToken;
    const deviceProof = params.device_proof ?? params.deviceProof;
    const explicitDeviceId = params.device_id ?? params.deviceId;
    const useCookie =
      params.use_cookie ?? params.useCookie ?? this.initConfig.useCookieRefresh ?? false;
    const boundDeviceId = this.resolveBoundDeviceId(explicitDeviceId, deviceProof);
    const partnerUid = params.partnerUid ?? params.partner_uid;
    const deviceIdHash = params.deviceIdHash ?? params.device_id_hash;
    const displayName = params.displayName ?? params.display_name;
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/partner/exchange",
      includeAppKey: true,
      includeCredentials: useCookie,
      extraHeaders: this.buildSecurityHeaders({
        captcha: {
          ...(captchaProvider ? { captcha_provider: captchaProvider } : {}),
          ...(captchaToken ? { captcha_token: captchaToken } : {}),
          ...(deviceProof ? { device_proof: deviceProof } : {}),
        },
      }),
      body: {
        partner_slug: slug,
        ...(params.token !== undefined ? { token: params.token } : {}),
        ...(partnerUid !== undefined ? { partner_uid: partnerUid } : {}),
        ...(params.timestamp !== undefined ? { timestamp: params.timestamp } : {}),
        ...(params.nonce !== undefined ? { nonce: params.nonce } : {}),
        ...(params.signature !== undefined ? { signature: params.signature } : {}),
        ...(boundDeviceId ? { device_id: boundDeviceId } : {}),
        ...(deviceIdHash !== undefined ? { device_id_hash: deviceIdHash } : {}),
        ...(displayName !== undefined ? { display_name: displayName } : {}),
        ...(useCookie ? { use_cookie: true } : {}),
      },
    });
    return this.persistSession(session, boundDeviceId);
  }

  async passkeyRegisterBegin(label?: string, stepUpToken?: string): Promise<PasskeyBeginResponse> {
    return this.transport.requestJson<PasskeyBeginResponse>({
      method: "POST",
      path: "/v1/auth/passkey/register/begin",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: label !== undefined ? { label } : {},
    });
  }

  async passkeyRegisterFinish(
    request: PasskeyFinishRequest,
    stepUpToken?: string,
  ): Promise<PasskeySummary> {
    return this.transport.requestJson<PasskeySummary>({
      method: "POST",
      path: "/v1/auth/passkey/register/finish",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: {
        ...request,
        tenant_id: request.tenant_id ?? this.initConfig.tenantId,
        app_id: request.app_id ?? this.initConfig.appId,
      },
    });
  }

  /**
   * End-to-end browser Passkey registration using navigator.credentials.create().
   */
  async registerPasskeyNative(options?: {
    readonly label?: string;
    readonly stepUpToken?: string;
    readonly credentialsContainer?: WebAuthnCredentialsContainerLike;
  }): Promise<PasskeySummary> {
    const begin = await this.passkeyRegisterBegin(options?.label, options?.stepUpToken);
    const credential = await createWebAuthnPasskeyCredential(
      begin.options,
      options?.credentialsContainer,
    );
    return this.passkeyRegisterFinish(
      {
        challenge_id: begin.challenge_id,
        label: options?.label,
        credential,
      },
      options?.stepUpToken,
    );
  }

  async passkeyLoginBegin(username?: string): Promise<PasskeyBeginResponse> {
    return this.transport.requestJson<PasskeyBeginResponse>({
      method: "POST",
      path: "/v1/auth/passkey/login/begin",
      body: {
        tenant_id: this.resolveTenantId(),
        app_id: this.initConfig.appId,
        ...(username ? { username } : {}),
      },
    });
  }

  async passkeyLoginFinish(request: PasskeyFinishRequest): Promise<AuthTokenPairResponse> {
    const useCookie = request.use_cookie ?? this.initConfig.useCookieRefresh ?? false;
    const boundDeviceId = this.resolveBoundDeviceId(request.device_id);
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/passkey/login/finish",
      includeCredentials: useCookie,
      body: {
        ...request,
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        ...(boundDeviceId ? { device_id: boundDeviceId } : {}),
        ...(request.platform ?? this.initConfig.platform
          ? { platform: request.platform ?? this.initConfig.platform }
          : {}),
        ...(useCookie ? { use_cookie: true } : {}),
      },
    });
    return this.persistSession(session, boundDeviceId);
  }

  /**
   * End-to-end browser Passkey login using navigator.credentials.get().
   */
  async loginPasskeyNative(options?: {
    readonly username?: string;
    readonly credentialsContainer?: WebAuthnCredentialsContainerLike;
  }): Promise<AuthTokenPairResponse> {
    const begin = await this.passkeyLoginBegin(options?.username);
    const credential = await getWebAuthnPasskeyAssertion(
      begin.options,
      options?.credentialsContainer,
    );
    return this.passkeyLoginFinish({
      challenge_id: begin.challenge_id,
      credential,
    });
  }

  async listPasskeys(): Promise<{ readonly passkeys: readonly PasskeySummary[] }> {
    return this.transport.requestJson<{ readonly passkeys: readonly PasskeySummary[] }>({
      method: "GET",
      path: "/v1/auth/passkeys",
      auth: true,
    });
  }

  async deletePasskey(
    credentialId: string,
    stepUpToken?: string,
  ): Promise<{ readonly deleted: boolean }> {
    if (credentialId.length < 8) {
      throw new OgsValidationError("credential_id must be at least 8 characters.");
    }
    return this.transport.requestJson<{ readonly deleted: boolean }>({
      method: "DELETE",
      path: `/v1/auth/passkeys/${encodeURIComponent(credentialId)}`,
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
    });
  }

  /**
   * Single-flight rotating refresh token exchange using cross-tab Web Locks / BroadcastChannel.
   * Supports both explicit refresh_token mode and HttpOnly cookie refresh mode.
   */
  async refreshToken(
    refreshTokenOverride?: string,
    deviceIdOverride?: string,
  ): Promise<AuthTokenPairResponse> {
    return this.refreshCoordinator.runSingleFlight(async () => {
      const current = this.sessionStore.get();
      const useCookie = Boolean(this.initConfig.useCookieRefresh && !refreshTokenOverride);
      const token = refreshTokenOverride ?? current?.refresh_token;
      if (!useCookie && (!token || token.length < 16)) {
        throw new OgsValidationError("A valid refresh_token (>= 16 chars) is required.");
      }
      const boundDeviceId =
        (deviceIdOverride && deviceIdOverride.length > 0 ? deviceIdOverride : undefined) ??
        (current?.device_id && current.device_id.length > 0 ? current.device_id : undefined) ??
        this.initConfig.deviceId;
      const body: Record<string, unknown> = {};
      if (!useCookie && token) {
        body.refresh_token = token;
      }
      if (boundDeviceId) {
        body.device_id = boundDeviceId;
      }
      if (this.initConfig.platform) {
        body.platform = this.initConfig.platform;
      }
      const session = await this.transport.requestJson<AuthTokenPairResponse>({
        method: "POST",
        path: "/v1/auth/refresh",
        includeCredentials: useCookie,
        skipAutoRefresh: true,
        retrySafe: false,
        extraHeaders: { "X-OGS-Client": "ogsdk" },
        body,
      });
      return this.persistSession(session, boundDeviceId);
    });
  }

  async logout(refreshTokenOverride?: string): Promise<LogoutResponse> {
    const session = this.sessionStore.get();
    const token = refreshTokenOverride ?? session?.refresh_token;
    try {
      return await this.transport.requestJson<LogoutResponse>({
        method: "POST",
        path: "/v1/auth/logout",
        auth: Boolean(session?.access_token),
        includeCredentials: this.initConfig.useCookieRefresh,
        skipAutoRefresh: true,
        body: token ? { refresh_token: token } : {},
      });
    } finally {
      this.clearSession();
    }
  }

  async logoutAll(stepUpToken?: string): Promise<LogoutAllResponse> {
    let keepSessionForStepUpRetry = false;
    try {
      return await this.transport.requestJson<LogoutAllResponse>({
        method: "POST",
        path: "/v1/auth/logout-all",
        auth: true,
        includeCredentials: this.initConfig.useCookieRefresh,
        extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
        body: {},
      });
    } catch (err) {
      if (
        err instanceof OgsStepUpRequiredError ||
        (err instanceof OgsError &&
          (err.httpStatus === 403 || err.httpStatus === 428 || err.httpStatus === 429))
      ) {
        keepSessionForStepUpRetry = true;
      }
      throw err;
    } finally {
      if (!keepSessionForStepUpRetry) {
        this.clearSession();
      }
    }
  }

  async deleteAccount(options?: {
    readonly reason?: string;
    readonly stepUpToken?: string;
  }): Promise<AccountDeleteResponse> {
    const res = await this.transport.requestJson<AccountDeleteResponse>({
      method: "POST",
      path: "/v1/auth/account-delete",
      auth: true,
      includeCredentials: this.initConfig.useCookieRefresh,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken: options?.stepUpToken }),
      body: options?.reason ? { reason: options.reason } : {},
    });
    this.clearSession();
    return res;
  }

  async listSessions(): Promise<{ readonly sessions: readonly SessionSummary[] }> {
    return this.transport.requestJson<{ readonly sessions: readonly SessionSummary[] }>({
      method: "GET",
      path: "/v1/auth/sessions",
      auth: true,
    });
  }

  // --- 2FA / TOTP, Recovery Codes & Step-Up ---

  async enrollTotp(issuer?: string, stepUpToken?: string): Promise<TotpEnrollResponse> {
    return this.transport.requestJson<TotpEnrollResponse>({
      method: "POST",
      path: "/v1/auth/mfa/totp/enroll",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: issuer ? { issuer } : {},
    });
  }

  async activateTotp(code: string): Promise<TotpActivateResponse> {
    if (!code || code.trim().length < 6) {
      throw new OgsValidationError("6-digit TOTP code is required.");
    }
    return this.transport.requestJson<TotpActivateResponse>({
      method: "POST",
      path: "/v1/auth/mfa/totp/activate",
      auth: true,
      body: { code: code.trim() },
    });
  }

  async disableTotp(stepUpToken: string): Promise<TotpDisableResponse> {
    if (!stepUpToken) {
      throw new OgsValidationError("stepUpToken is required to disable TOTP.");
    }
    return this.transport.requestJson<TotpDisableResponse>({
      method: "POST",
      path: "/v1/auth/mfa/totp/disable",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: {},
    });
  }

  async regenerateRecoveryCodes(stepUpToken: string): Promise<RecoveryCodesResponse> {
    if (!stepUpToken) {
      throw new OgsValidationError("stepUpToken is required to regenerate recovery codes.");
    }
    return this.transport.requestJson<RecoveryCodesResponse>({
      method: "POST",
      path: "/v1/auth/mfa/recovery-codes/regenerate",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: {},
    });
  }

  async verifyStepUp(request: StepUpVerifyRequest): Promise<StepUpVerifyResponse> {
    if (!request.challenge_id) {
      throw new OgsValidationError("challenge_id is required for step-up verification.");
    }
    return this.transport.requestJson<StepUpVerifyResponse>({
      method: "POST",
      path: "/v1/auth/mfa/step-up/verify",
      auth: true,
      body: request,
    });
  }

  // --- Trusted Devices (ES256 P-256 non-extractable) ---

  async trustDevice(
    request?: TrustDeviceRequest,
    stepUpToken?: string,
  ): Promise<TrustedDeviceSummary> {
    const deviceId = request?.device_id ?? this.initConfig.deviceId ?? `dev_${randomHex(12)}`;
    let jwk = request?.public_key_jwk;
    if (!jwk) {
      const record = await this.trustedDevice.getOrCreateKeyPair(deviceId);
      jwk = record.publicKeyJwk;
    }
    return this.transport.requestJson<TrustedDeviceSummary>({
      method: "POST",
      path: "/v1/auth/devices/trust",
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
      body: {
        device_id: deviceId,
        public_key_jwk: jwk,
        ...(request?.device_name ? { device_name: request.device_name } : {}),
        ...(request?.platform ?? this.initConfig.platform
          ? { platform: request?.platform ?? this.initConfig.platform }
          : {}),
        ...(request?.trust_days !== undefined ? { trust_days: request.trust_days } : {}),
      },
    });
  }

  async listDevices(): Promise<{ readonly devices: readonly TrustedDeviceSummary[] }> {
    return this.transport.requestJson<{ readonly devices: readonly TrustedDeviceSummary[] }>({
      method: "GET",
      path: "/v1/auth/devices",
      auth: true,
    });
  }

  async revokeDevice(deviceId: string, stepUpToken?: string): Promise<RevokeDeviceResponse> {
    if (!deviceId || deviceId.length < 8) {
      throw new OgsValidationError("device_id must be at least 8 characters.");
    }
    const res = await this.transport.requestJson<RevokeDeviceResponse>({
      method: "DELETE",
      path: `/v1/auth/devices/${encodeURIComponent(deviceId)}`,
      auth: true,
      extraHeaders: this.buildSecurityHeaders({ stepUpToken }),
    });
    await this.trustedDevice.deleteKeyPair(deviceId);
    return res;
  }

  async signDeviceProof(
    nonce: string,
    tenantId?: string,
    deviceId?: string,
  ): Promise<string> {
    const resolvedTenant = this.resolveTenantId(tenantId);
    const resolvedDevice = deviceId ?? this.initConfig.deviceId;
    if (!resolvedDevice) {
      throw new OgsValidationError("deviceId is required to sign X-OGS-Device-Proof.");
    }
    const ts = this.sessionClock.estimatedServerUnixSec();
    return this.trustedDevice.signDeviceProof(nonce, resolvedTenant, resolvedDevice, ts);
  }

  // --- Adaptive CAPTCHA & Native ALTCHA SHA-256 PoW ---

  async fetchCaptchaChallenge(
    action = "login",
    tenantId?: string,
  ): Promise<AltchaChallenge> {
    return this.transport.requestJson<AltchaChallenge>({
      method: "GET",
      path: "/v1/auth/captcha/challenge",
      query: {
        tenant_id: tenantId ?? this.initConfig.tenantId,
        action,
      },
    });
  }

  solveAltchaChallenge(
    challenge: AltchaChallenge,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly token: string; readonly payload: AltchaPayload }> {
    return solveAltchaChallenge(challenge, options);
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
        app_id: report.app_id ?? this.initConfig.appId,
        server_id: report.server_id,
        server_name: report.server_name,
        role_id: report.role_id,
        role_name: report.role_name,
        role_level: report.role_level,
        ...(report.vip_level !== undefined ? { vip_level: report.vip_level } : {}),
        ...(report.extra_meta !== undefined ? { extra_meta: report.extra_meta } : {}),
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
      retrySafe: true,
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
    gameSlug: pickField<string>(rec, ["gameSlug", "game_slug", "GameSlug"]),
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
    useCookieRefresh: pickBoolField(rec, [
      "useCookieRefresh",
      "use_cookie_refresh",
      "UseCookieRefresh",
    ]),
    deviceId: pickField<string>(rec, ["deviceId", "device_id", "DeviceId"]),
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
    gameSlug: pickField<string>(rec, ["gameSlug", "game_slug", "GameSlug"]),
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
  loginWithPartner(
    partnerSlug: string,
    params: PartnerLoginParams | Record<string, unknown> | string,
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
  deletePasskey(credentialId: string, stepUpToken?: string): Promise<{ readonly deleted: boolean }>;
  refreshToken(refreshTokenOverride?: string): Promise<AuthTokenPairResponse>;
  logout(refreshTokenOverride?: string): Promise<LogoutResponse>;
  logoutAll(stepUpToken?: string): Promise<LogoutAllResponse>;
  deleteAccount(options?: { readonly reason?: string; readonly stepUpToken?: string }): Promise<AccountDeleteResponse>;
  listSessions(): Promise<{ readonly sessions: readonly SessionSummary[] }>;
  enrollTotp(issuer?: string, stepUpToken?: string): Promise<TotpEnrollResponse>;
  activateTotp(code: string): Promise<TotpActivateResponse>;
  disableTotp(stepUpToken: string): Promise<TotpDisableResponse>;
  regenerateRecoveryCodes(stepUpToken: string): Promise<RecoveryCodesResponse>;
  verifyStepUp(request: StepUpVerifyRequest | Record<string, unknown> | string): Promise<StepUpVerifyResponse>;
  trustDevice(request?: TrustDeviceRequest | Record<string, unknown> | string, stepUpToken?: string): Promise<TrustedDeviceSummary>;
  listDevices(): Promise<{ readonly devices: readonly TrustedDeviceSummary[] }>;
  revokeDevice(deviceId: string, stepUpToken?: string): Promise<RevokeDeviceResponse>;
  signDeviceProof(nonce: string, tenantId?: string, deviceId?: string): Promise<string>;
  fetchCaptchaChallenge(action?: string, tenantId?: string): Promise<AltchaChallenge>;
  solveAltchaChallenge(challenge: AltchaChallenge): Promise<{ readonly token: string; readonly payload: AltchaPayload }>;
  track(event: string, props?: Readonly<Record<string, unknown>>): OgsTelemetryEvent | null;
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
  readonly auth: OgsAuthNamespace;
  readonly players: OgsPlayersNamespace;
  readonly saves: OgsSavesNamespace;
  readonly catalog: OgsCatalogNamespace;
  readonly iap: OgsIapNamespace;
  readonly ads: OgsAdsNamespace;
  readonly liveops: OgsLiveOpsNamespace;
  readonly mail: OgsMailNamespace;
  readonly leaderboards: OgsLeaderboardsNamespace;
  readonly art: OgsArtNamespace;
  readonly fonts: OgsFontsNamespace;
  readonly i18n: OgsI18nNamespace;
  readonly analytics: OgsAnalyticsNamespace;
  readonly config: OgsConfigNamespace;
  readonly lobby: OgsLobbyNamespace;
  readonly assets: OgsAssetsNamespace;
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
        captcha_provider: pickField<string>(rec, ["captcha_provider", "captchaProvider"]),
        captcha_token: pickField<string>(rec, ["captcha_token", "captchaToken"]),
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
    loginWithPartner(partnerSlug, params) {
      const rec = parseRecordInput(params, "loginWithPartner");
      const rawUseCookie = rec.use_cookie !== undefined ? rec.use_cookie : rec.useCookie;
      return requireClient().loginWithPartner(partnerSlug, {
        token: pickField<string>(rec, ["token"]),
        partnerUid: pickField<string>(rec, ["partnerUid", "partner_uid"]),
        timestamp: typeof rec.timestamp === "number" ? rec.timestamp : undefined,
        nonce: pickField<string>(rec, ["nonce"]),
        signature: pickField<string>(rec, ["signature"]),
        deviceIdHash: pickField<string>(rec, ["deviceIdHash", "device_id_hash"]),
        displayName: pickField<string>(rec, ["displayName", "display_name"]),
        device_id: pickField<string>(rec, ["device_id", "deviceId"]),
        captcha_provider: pickField<string>(rec, ["captcha_provider", "captchaProvider"]),
        captcha_token: pickField<string>(rec, ["captcha_token", "captchaToken"]),
        device_proof: pickField<string>(rec, ["device_proof", "deviceProof"]),
        ...(typeof rawUseCookie === "boolean" ? { use_cookie: rawUseCookie } : {}),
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
    deletePasskey(credentialId, stepUpToken) {
      return requireClient().deletePasskey(credentialId, stepUpToken);
    },
    refreshToken(refreshTokenOverride) {
      return requireClient().refreshToken(refreshTokenOverride);
    },
    logout(refreshTokenOverride) {
      return requireClient().logout(refreshTokenOverride);
    },
    logoutAll(stepUpToken) {
      return requireClient().logoutAll(stepUpToken);
    },
    deleteAccount(options) {
      return requireClient().deleteAccount(options);
    },
    listSessions() {
      return requireClient().listSessions();
    },
    enrollTotp(issuer, stepUpToken) {
      return requireClient().enrollTotp(issuer, stepUpToken);
    },
    activateTotp(code) {
      return requireClient().activateTotp(code);
    },
    disableTotp(stepUpToken) {
      return requireClient().disableTotp(stepUpToken);
    },
    regenerateRecoveryCodes(stepUpToken) {
      return requireClient().regenerateRecoveryCodes(stepUpToken);
    },
    verifyStepUp(request) {
      const rec = parseRecordInput(request, "verifyStepUp");
      return requireClient().verifyStepUp({
        challenge_id: pickField<string>(rec, ["challenge_id", "challengeId"]) ?? "",
        method: (pickField<string>(rec, ["method"]) ?? "totp") as StepUpVerifyRequest["method"],
        code: pickField<string>(rec, ["code"]),
        recovery_code: pickField<string>(rec, ["recovery_code", "recoveryCode"]),
        passkey_challenge_id: pickField<string>(rec, ["passkey_challenge_id", "passkeyChallengeId"]),
        passkey_credential: rec.passkey_credential as Readonly<Record<string, unknown>> | undefined,
      });
    },
    trustDevice(request, stepUpToken) {
      if (!request) {
        return requireClient().trustDevice(undefined, stepUpToken);
      }
      const rec = parseRecordInput(request, "trustDevice");
      return requireClient().trustDevice(
        {
          device_id: pickField<string>(rec, ["device_id", "deviceId"]),
          device_name: pickField<string>(rec, ["device_name", "deviceName"]),
          platform: pickField<string>(rec, ["platform"]),
          trust_days: typeof rec.trust_days === "number" ? rec.trust_days : undefined,
        },
        stepUpToken ?? pickField<string>(rec, ["step_up_token", "stepUpToken"]),
      );
    },
    listDevices() {
      return requireClient().listDevices();
    },
    revokeDevice(deviceId, stepUpToken) {
      return requireClient().revokeDevice(deviceId, stepUpToken);
    },
    signDeviceProof(nonce, tenantId, deviceId) {
      return requireClient().signDeviceProof(nonce, tenantId, deviceId);
    },
    fetchCaptchaChallenge(action, tenantId) {
      return requireClient().fetchCaptchaChallenge(action, tenantId);
    },
    solveAltchaChallenge(challenge) {
      return requireClient().solveAltchaChallenge(challenge);
    },
    track(event, props) {
      return requireClient().track(event, props);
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
    auth: {
      getSession: () => requireClient().auth.getSession(),
      clearSession: () => requireClient().auth.clearSession(),
      fetchJwks: () => requireClient().auth.fetchJwks(),
      loginGuest: (req) => requireClient().auth.loginGuest(req),
      loginOidc: (provider, req) => requireClient().auth.loginOidc(provider, req),
      loginWithPartner: (partnerSlug, params) =>
        requireClient().auth.loginWithPartner(partnerSlug, params),
      passkeyRegisterBegin: (label, stepUpToken) =>
        requireClient().auth.passkeyRegisterBegin(label, stepUpToken),
      passkeyRegisterFinish: (req, stepUpToken) =>
        requireClient().auth.passkeyRegisterFinish(req, stepUpToken),
      registerPasskeyNative: (opts) => requireClient().auth.registerPasskeyNative(opts),
      passkeyLoginBegin: (username) => requireClient().auth.passkeyLoginBegin(username),
      passkeyLoginFinish: (req) => requireClient().auth.passkeyLoginFinish(req),
      loginPasskeyNative: (opts) => requireClient().auth.loginPasskeyNative(opts),
      listPasskeys: () => requireClient().auth.listPasskeys(),
      deletePasskey: (credentialId, stepUpToken) =>
        requireClient().auth.deletePasskey(credentialId, stepUpToken),
      refreshToken: (override, deviceId) =>
        requireClient().auth.refreshToken(override, deviceId),
      logout: (override) => requireClient().auth.logout(override),
      logoutAll: (stepUpToken) => requireClient().auth.logoutAll(stepUpToken),
      deleteAccount: (opts) => requireClient().auth.deleteAccount(opts),
      listSessions: () => requireClient().auth.listSessions(),
      enrollTotp: (issuer, stepUpToken) => requireClient().auth.enrollTotp(issuer, stepUpToken),
      activateTotp: (code) => requireClient().auth.activateTotp(code),
      disableTotp: (stepUpToken) => requireClient().auth.disableTotp(stepUpToken),
      regenerateRecoveryCodes: (stepUpToken) =>
        requireClient().auth.regenerateRecoveryCodes(stepUpToken),
      verifyStepUp: (req) => requireClient().auth.verifyStepUp(req),
      trustDevice: (req, stepUpToken) => requireClient().auth.trustDevice(req, stepUpToken),
      listDevices: () => requireClient().auth.listDevices(),
      revokeDevice: (deviceId, stepUpToken) =>
        requireClient().auth.revokeDevice(deviceId, stepUpToken),
      signDeviceProof: (nonce, tenantId, deviceId) =>
        requireClient().auth.signDeviceProof(nonce, tenantId, deviceId),
      fetchCaptchaChallenge: (action, tenantId) =>
        requireClient().auth.fetchCaptchaChallenge(action, tenantId),
      solveAltchaChallenge: (challenge, opts) =>
        requireClient().auth.solveAltchaChallenge(challenge, opts),
    },
    players: {
      getProfile: () => requireClient().players.getProfile(),
      updateProfile: (req) => requireClient().players.updateProfile(req),
      syncRole: (report) => requireClient().players.syncRole(report),
      listRoles: (serverId) => requireClient().players.listRoles(serverId),
    },
    saves: {
      list: () => requireClient().saves.list(),
      get: (slotKey) => requireClient().saves.get(slotKey),
      put: (slotKey, payload, expectedRevision) =>
        requireClient().saves.put(slotKey, payload, expectedRevision),
      putRaw: (slotKey, payloadJson, expectedRevision) =>
        requireClient().saves.putRaw(slotKey, payloadJson, expectedRevision),
      delete: (slotKey) => requireClient().saves.delete(slotKey),
    },
    catalog: {
      listItems: (opts) => requireClient().catalog.listItems(opts),
    },
    iap: {
      getCheckoutSheet: (req) => requireClient().iap.getCheckoutSheet(req),
      verifyIap: (req, idempotencyKey) => requireClient().iap.verifyIap(req, idempotencyKey),
    },
    ads: {
      createIntent: (req) => requireClient().ads.createIntent(req),
      createAdIntent: (req) => requireClient().ads.createAdIntent(req),
    },
    liveops: {
      getOffers: (opts) => requireClient().liveops.getOffers(opts),
      claimCheckin: (day, cycleKey) => requireClient().liveops.claimCheckin(day, cycleKey),
      redeemPromo: (code) => requireClient().liveops.redeemPromo(code),
    },
    mail: {
      list: (limit) => requireClient().mail.list(limit),
      markRead: (mailId) => requireClient().mail.markRead(mailId),
      claim: (mailId) => requireClient().mail.claim(mailId),
    },
    leaderboards: {
      submit: (boardKey, score, durationSec, opts) =>
        requireClient().leaderboards.submit(boardKey, score, durationSec, opts),
      get: (boardKey, opts) => requireClient().leaderboards.get(boardKey, opts),
    },
    art: {
      getActiveManifest: (gameSlug, opts) =>
        requireClient().art.getActiveManifest(gameSlug, opts),
    },
    fonts: {
      getLocaleFont: (locale, gameSlug, opts) =>
        requireClient().fonts.getLocaleFont(locale, gameSlug, opts),
    },
    i18n: {
      loadBundle: (locale, gameSlug, opts) =>
        requireClient().i18n.loadBundle(locale, gameSlug, opts),
    },
    analytics: {
      track: (eventName, props) => requireClient().analytics.track(eventName, props),
      flush: (opts) => requireClient().analytics.flush(opts),
      pendingCount: () => requireClient().analytics.pendingCount(),
      onError: (listener) => requireClient().analytics.onError(listener),
      reportError: (error, context) => requireClient().analytics.reportError(error, context),
    },
    config: {
      getPublicFlags: () => requireClient().config.getPublicFlags(),
      getFlagBool: (key, defaultValue) => requireClient().config.getFlagBool(key, defaultValue),
      getFlagString: (key, defaultValue) => requireClient().config.getFlagString(key, defaultValue),
      getFlagInt: (key, defaultValue) => requireClient().config.getFlagInt(key, defaultValue),
      getCachedRuntimeConfig: () => requireClient().config.getCachedRuntimeConfig(),
      fetchRuntimeConfig: (opts) => requireClient().config.fetchRuntimeConfig(opts),
      onMaintenance: (listener) => requireClient().config.onMaintenance(listener),
      onForceUpdate: (listener) => requireClient().config.onForceUpdate(listener),
      onKillSwitch: (listener) => requireClient().config.onKillSwitch(listener),
    },
    lobby: {
      getCatalog: (opts) => requireClient().lobby.getCatalog(opts),
      getLaunchSpec: (gameSlug, opts) => requireClient().lobby.getLaunchSpec(gameSlug, opts),
      prepareGame: (gameSlug, opts) => requireClient().lobby.prepareGame(gameSlug, opts),
      getInstalledGames: () => requireClient().lobby.getInstalledGames(),
      clearGameCache: (gameSlug) => requireClient().lobby.clearGameCache(gameSlug),
      readCachedGameBundle: (gameSlug) => requireClient().lobby.readCachedGameBundle(gameSlug),
      createBundleBlobUrl: (gameSlug) => requireClient().lobby.createBundleBlobUrl(gameSlug),
      revokeBundleBlobUrl: (blobUrl) => requireClient().lobby.revokeBundleBlobUrl(blobUrl),
    },
    assets: {
      listAssets: (filter) => requireClient().assets.listAssets(filter),
      resolveAsset: (assetId, opts) => requireClient().assets.resolveAsset(assetId, opts),
      downloadAsset: (assetId, opts) => requireClient().assets.downloadAsset(assetId, opts),
    },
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
