import { assertDecimalAmount } from "./decimal.ts";
import {
  OgsError,
  OgsNetworkError,
  OgsPolicyError,
  OgsValidationError,
  extractJsonObjectFieldRaw,
} from "./errors.ts";
import type { OgsHttpTransport } from "./http.ts";
import type { WebAuthnCredentialsContainerLike } from "./security.ts";
import type { OgsTelemetryClient } from "./telemetry.ts";
import type {
  AccountDeleteResponse,
  AdIntentRequest,
  AdIntentResponse,
  AltchaChallenge,
  AltchaPayload,
  AnalyticsEventInput,
  AnalyticsIngestResponse,
  ArtManifestResult,
  AuthTokenPairResponse,
  BillingOrderResponse,
  CachedResult,
  CatalogItemsResponse,
  CatalogItemView,
  CheckoutSheetRequest,
  CheckoutSheetResponse,
  ClaimCheckinResponse,
  ClaimMailResponse,
  CloudSaveSlot,
  CloudSaveSummary,
  FetchLike,
  GameManifestResponse,
  GuestLoginRequest,
  I18nBundleResult,
  IapVerifyRequest,
  JwksDocument,
  LeaderboardResponse,
  LiveOpsOffersResponse,
  LocaleFontsResult,
  LogoutAllResponse,
  LogoutResponse,
  MailMessage,
  OAuthTokenRequest,
  OgsErrorReport,
  OgsMaintenanceInfo,
  OgsManifestPlatform,
  OgsRuntimePlatform,
  OgsSession,
  OgsTelemetryEvent,
  PartnerLoginParams,
  PasskeyBeginResponse,
  PasskeyFinishRequest,
  PasskeySummary,
  PlayerProfile,
  PlayerRoleReport,
  PlayerRoleReportResponse,
  PlayerRolesListResponse,
  RecoveryCodesResponse,
  RedeemPromoResponse,
  RevokeDeviceResponse,
  RewardItem,
  RuntimeConfigResponse,
  SessionSummary,
  StepUpVerifyRequest,
  StepUpVerifyResponse,
  SubmitScoreOptions,
  SubmitScoreResponse,
  TotpActivateResponse,
  TotpDisableResponse,
  TotpEnrollResponse,
  TrustDeviceRequest,
  TrustedDeviceSummary,
  UpdateProfileRequest,
} from "./types.ts";
import { validateHttpsUrl } from "./validators.ts";

const SLOT_OR_BOARD_KEY_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;
const PROMO_CODE_MIN_LEN = 3;
const PROMO_CODE_MAX_LEN = 64;
const MAX_ANALYTICS_BATCH_SIZE = 50;
const MAX_ANALYTICS_BATCH_BYTES = 56 * 1024;
const MAX_ANALYTICS_5XX_RETRIES_BEFORE_BISECT = 3;

function utf8ByteLength(str: string): number {
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      i += 1;
      bytes += 4;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function isTransientAnalyticsError(err: unknown): boolean {
  if (err instanceof OgsNetworkError) {
    return true;
  }
  if (err instanceof OgsError) {
    const status = err.httpStatus;
    if (status === 0 || status === 401 || status === 408 || status === 429 || status >= 500) {
      return true;
    }
    return false;
  }
  return true;
}

function isServer500PoisonCandidate(err: unknown): boolean {
  return err instanceof OgsError && err.httpStatus === 500;
}

function isBisectableAnalyticsError(err: unknown): boolean {
  if (err instanceof OgsError) {
    return err.httpStatus === 400 || err.httpStatus === 413 || err.httpStatus === 422;
  }
  return false;
}

export function validateSlotKey(slotKey: string): string {
  const trimmed = slotKey.trim();
  if (!SLOT_OR_BOARD_KEY_PATTERN.test(trimmed) || trimmed === "." || trimmed === "..") {
    throw new OgsValidationError("slotKey must match ^[a-zA-Z0-9._-]{1,64}$ and cannot be '.' or '..'.");
  }
  return trimmed;
}

export function validateBoardKey(boardKey: string): string {
  const trimmed = boardKey.trim();
  if (!SLOT_OR_BOARD_KEY_PATTERN.test(trimmed) || trimmed === "." || trimmed === "..") {
    throw new OgsValidationError("boardKey must match ^[a-zA-Z0-9._-]{1,64}$ and cannot be '.' or '..'.");
  }
  return trimmed;
}

export function validateRewards(rewards: readonly RewardItem[] | undefined, context: string): void {
  if (!Array.isArray(rewards)) {
    return;
  }
  for (let i = 0; i < rewards.length; i++) {
    const rw = rewards[i];
    if (rw && rw.type === "CURRENCY" && rw.amount_dec !== undefined) {
      assertDecimalAmount(rw.amount_dec, `${context}[${i}].amount_dec`);
    }
  }
}

export function validateCatalogItems(items: readonly CatalogItemView[] | undefined, context: string): void {
  if (!Array.isArray(items)) {
    return;
  }
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    assertDecimalAmount(item.price_dec, `${context}[${i}].price_dec`);
    validateRewards(item.rewards, `${context}[${i}].rewards`);
  }
}

export function resolveCatalogBuildProfile(activeProfile: string, requested?: string): string {
  const normalized = requested ? requested.trim().toUpperCase() : "";
  if (activeProfile === "STORE_SAFE") {
    if (normalized && normalized !== "STORE_SAFE") {
      throw new OgsPolicyError(
        `buildProfile '${requested}' is forbidden under STORE_SAFE build profile.`,
      );
    }
    return "STORE_SAFE";
  }
  return normalized || activeProfile;
}

// --- 14 Ergonomic Namespace Interfaces ---

export interface OgsAuthNamespace {
  getSession(): OgsSession | null;
  clearSession(): void;
  fetchJwks(): Promise<JwksDocument>;
  loginGuest(request: GuestLoginRequest): Promise<AuthTokenPairResponse>;
  loginOidc(provider: "apple" | "google", request: OAuthTokenRequest): Promise<AuthTokenPairResponse>;
  loginWithPartner(partnerSlug: string, params: PartnerLoginParams): Promise<AuthTokenPairResponse>;
  passkeyRegisterBegin(label?: string, stepUpToken?: string): Promise<PasskeyBeginResponse>;
  passkeyRegisterFinish(request: PasskeyFinishRequest, stepUpToken?: string): Promise<PasskeySummary>;
  registerPasskeyNative(options?: {
    readonly label?: string;
    readonly stepUpToken?: string;
    readonly credentialsContainer?: WebAuthnCredentialsContainerLike;
  }): Promise<PasskeySummary>;
  passkeyLoginBegin(username?: string): Promise<PasskeyBeginResponse>;
  passkeyLoginFinish(request: PasskeyFinishRequest): Promise<AuthTokenPairResponse>;
  loginPasskeyNative(options?: {
    readonly username?: string;
    readonly credentialsContainer?: WebAuthnCredentialsContainerLike;
  }): Promise<AuthTokenPairResponse>;
  listPasskeys(): Promise<{ readonly passkeys: readonly PasskeySummary[] }>;
  deletePasskey(credentialId: string, stepUpToken?: string): Promise<{ readonly deleted: boolean }>;
  refreshToken(refreshTokenOverride?: string, deviceIdOverride?: string): Promise<AuthTokenPairResponse>;
  logout(refreshTokenOverride?: string): Promise<LogoutResponse>;
  logoutAll(stepUpToken?: string): Promise<LogoutAllResponse>;
  deleteAccount(options?: {
    readonly reason?: string;
    readonly stepUpToken?: string;
  }): Promise<AccountDeleteResponse>;
  listSessions(): Promise<{ readonly sessions: readonly SessionSummary[] }>;
  enrollTotp(issuer?: string, stepUpToken?: string): Promise<TotpEnrollResponse>;
  activateTotp(code: string): Promise<TotpActivateResponse>;
  disableTotp(stepUpToken: string): Promise<TotpDisableResponse>;
  regenerateRecoveryCodes(stepUpToken: string): Promise<RecoveryCodesResponse>;
  verifyStepUp(request: StepUpVerifyRequest): Promise<StepUpVerifyResponse>;
  trustDevice(request?: TrustDeviceRequest, stepUpToken?: string): Promise<TrustedDeviceSummary>;
  listDevices(): Promise<{ readonly devices: readonly TrustedDeviceSummary[] }>;
  revokeDevice(deviceId: string, stepUpToken?: string): Promise<RevokeDeviceResponse>;
  signDeviceProof(nonce: string, tenantId?: string, deviceId?: string): Promise<string>;
  fetchCaptchaChallenge(action?: string, tenantId?: string): Promise<AltchaChallenge>;
  solveAltchaChallenge(
    challenge: AltchaChallenge,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly token: string; readonly payload: AltchaPayload }>;
}

export interface OgsPlayersNamespace {
  getProfile(): Promise<PlayerProfile>;
  updateProfile(request: UpdateProfileRequest): Promise<PlayerProfile>;
  syncRole(report: PlayerRoleReport): Promise<PlayerRoleReportResponse>;
  listRoles(serverId?: string): Promise<PlayerRolesListResponse>;
}

export interface OgsSavesNamespace {
  list(): Promise<readonly CloudSaveSummary[]>;
  get(slotKey: string): Promise<CloudSaveSlot>;
  put(
    slotKey: string,
    payload: Readonly<Record<string, unknown>> | string,
    expectedRevision?: number,
  ): Promise<CloudSaveSlot>;
  putRaw(
    slotKey: string,
    payloadJson: string,
    expectedRevision?: number,
  ): Promise<CloudSaveSlot>;
  delete(slotKey: string): Promise<void>;
}

export interface OgsCatalogNamespace {
  listItems(options?: {
    readonly locale?: string;
    readonly buildProfile?: string;
  }): Promise<CatalogItemsResponse>;
}

export interface OgsIapNamespace {
  getCheckoutSheet(request: CheckoutSheetRequest): Promise<CheckoutSheetResponse>;
  verifyIap(request: IapVerifyRequest, idempotencyKey: string): Promise<BillingOrderResponse>;
}

export interface OgsAdsNamespace {
  createIntent(request: AdIntentRequest): Promise<AdIntentResponse>;
  createAdIntent(request: AdIntentRequest): Promise<AdIntentResponse>;
}

export interface OgsLiveOpsNamespace {
  getOffers(options?: {
    readonly locale?: string;
    readonly buildProfile?: string;
  }): Promise<LiveOpsOffersResponse>;
  claimCheckin(day: number, cycleKey?: string): Promise<ClaimCheckinResponse>;
  redeemPromo(code: string): Promise<RedeemPromoResponse>;
}

export interface OgsMailNamespace {
  list(limit?: number): Promise<readonly MailMessage[]>;
  markRead(mailId: string): Promise<MailMessage>;
  claim(mailId: string): Promise<ClaimMailResponse>;
}

export interface OgsLeaderboardsNamespace {
  submit(
    boardKey: string,
    score: number,
    durationSec: number,
    options?: SubmitScoreOptions,
  ): Promise<SubmitScoreResponse>;
  get(
    boardKey: string,
    options?: {
      readonly season?: string;
      readonly limit?: number;
      readonly aroundMe?: boolean;
    },
  ): Promise<LeaderboardResponse>;
}

export interface OgsManifestFacadeOptions {
  readonly tenant?: string;
  readonly locale?: string;
  readonly platform?: OgsManifestPlatform;
  readonly cachedETag?: string;
}

export interface OgsArtNamespace {
  getActiveManifest(
    gameSlug?: string,
    options?: OgsManifestFacadeOptions,
  ): Promise<ArtManifestResult>;
}

export interface OgsFontsNamespace {
  getLocaleFont(
    locale?: string,
    gameSlug?: string,
    options?: Omit<OgsManifestFacadeOptions, "locale">,
  ): Promise<LocaleFontsResult>;
}

export interface OgsI18nNamespace {
  loadBundle(
    locale?: string,
    gameSlug?: string,
    options?: Omit<OgsManifestFacadeOptions, "locale">,
  ): Promise<I18nBundleResult>;
}

export interface OgsAnalyticsNamespace {
  track(eventName: string, props?: Readonly<Record<string, unknown>>): OgsTelemetryEvent | null;
  flush(options?: { readonly sessionId?: string }): Promise<AnalyticsIngestResponse>;
  pendingCount(): number;
  onError(listener: (report: OgsErrorReport) => void): () => void;
  reportError(error: unknown, context?: Readonly<Record<string, unknown>>): OgsErrorReport;
}

export interface OgsConfigNamespace {
  getPublicFlags(): Readonly<Record<string, boolean | string | number>>;
  getFlagBool(key: string, defaultValue?: boolean): boolean;
  getFlagString(key: string, defaultValue?: string): string;
  getFlagInt(key: string, defaultValue?: number): number;
  getCachedRuntimeConfig(): RuntimeConfigResponse | null;
  fetchRuntimeConfig(options?: {
    readonly platform?: OgsRuntimePlatform;
    readonly locale?: string;
    readonly tenantHint?: string;
  }): Promise<CachedResult<RuntimeConfigResponse>>;
  onMaintenance(listener: (info: OgsMaintenanceInfo) => void): () => void;
  onForceUpdate(listener: (minVersion: string, storeUrl: string) => void): () => void;
  onKillSwitch(listener: (module: string, reason: string) => void): () => void;
}

// --- Internal Facade Builders ---

export interface GameServicesDeps {
  readonly transport: OgsHttpTransport;
  readonly telemetry: OgsTelemetryClient;
  readonly fetchImpl: FetchLike;
  readonly buildProfile: string;
  readonly defaultLocale: string;
  readonly defaultGameSlug: string;
  readonly allowInsecureLocalhost?: boolean;
  readonly timeoutMs: number;
  readonly upsertPlayerRole: (report: PlayerRoleReport) => Promise<PlayerRoleReportResponse>;
  readonly fetchManifest: (
    gameSlug: string,
    options?: OgsManifestFacadeOptions,
  ) => Promise<CachedResult<GameManifestResponse>>;
  readonly getCachedRuntimeConfig: () => RuntimeConfigResponse | null;
}

function resolveSlug(explicitSlug: string | undefined, defaultSlug: string): string {
  const slug = (explicitSlug ?? defaultSlug).trim().toLowerCase().replace(/_/g, "-");
  if (!slug) {
    throw new OgsValidationError("gameSlug is required (or set gameSlug/appId in init config).");
  }
  return slug;
}

export function createPlayersNamespace(deps: GameServicesDeps): OgsPlayersNamespace {
  return {
    async getProfile(): Promise<PlayerProfile> {
      const profile = await deps.transport.requestJson<PlayerProfile>({
        method: "GET",
        path: "/v1/player/profile",
        auth: true,
      });
      if (Array.isArray(profile.balances)) {
        for (let i = 0; i < profile.balances.length; i++) {
          assertDecimalAmount(profile.balances[i].balance_dec, `balances[${i}].balance_dec`);
        }
      }
      return profile;
    },

    async updateProfile(request: UpdateProfileRequest): Promise<PlayerProfile> {
      if (request.avatar_url !== undefined && request.avatar_url !== "") {
        validateHttpsUrl(request.avatar_url, {
          allowInsecureLocalhost: false,
          label: "avatar_url",
        });
      }
      const profile = await deps.transport.requestJson<PlayerProfile>({
        method: "PUT",
        path: "/v1/player/profile",
        auth: true,
        body: request,
      });
      if (Array.isArray(profile.balances)) {
        for (let i = 0; i < profile.balances.length; i++) {
          assertDecimalAmount(profile.balances[i].balance_dec, `balances[${i}].balance_dec`);
        }
      }
      return profile;
    },

    syncRole(report: PlayerRoleReport): Promise<PlayerRoleReportResponse> {
      return deps.upsertPlayerRole(report);
    },

    listRoles(serverId?: string): Promise<PlayerRolesListResponse> {
      return deps.transport.requestJson<PlayerRolesListResponse>({
        method: "GET",
        path: "/v1/player/roles",
        auth: true,
        query: serverId ? { server_id: serverId } : undefined,
      });
    },
  };
}

export function createSavesNamespace(deps: GameServicesDeps): OgsSavesNamespace {
  const attachRawPayload = (slot: CloudSaveSlot, rawText: string): CloudSaveSlot => {
    const rawPayloadJson = extractJsonObjectFieldRaw(rawText, "payload");
    return rawPayloadJson !== undefined ? { ...slot, rawPayloadJson } : slot;
  };

  const putRawImpl = async (
    slotKey: string,
    payloadJson: string,
    expectedRevision?: number,
  ): Promise<CloudSaveSlot> => {
    const safeKey = validateSlotKey(slotKey);
    const trimmed = payloadJson.trim();
    if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
      throw new OgsValidationError("Cloud save payloadJson must be a JSON object string.");
    }
    let parsedCheck: unknown;
    try {
      parsedCheck = JSON.parse(trimmed);
    } catch {
      throw new OgsValidationError("Cloud save payloadJson is not valid JSON.");
    }
    if (parsedCheck === null || typeof parsedCheck !== "object" || Array.isArray(parsedCheck)) {
      throw new OgsValidationError("Cloud save payloadJson must represent a JSON object.");
    }
    if (
      expectedRevision !== undefined &&
      (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0)
    ) {
      throw new OgsValidationError("expectedRevision must be a non-negative integer.");
    }
    const rawBody =
      expectedRevision !== undefined
        ? `{"expected_revision":${expectedRevision},"payload":${trimmed}}`
        : `{"payload":${trimmed}}`;
    const res = await deps.transport.requestJsonWithRawText<CloudSaveSlot>({
      method: "PUT",
      path: `/v1/saves/${encodeURIComponent(safeKey)}`,
      auth: true,
      rawBody,
    });
    return attachRawPayload(res.data, res.rawText);
  };

  return {
    async list(): Promise<readonly CloudSaveSummary[]> {
      const res = await deps.transport.requestJson<{ readonly slots: readonly CloudSaveSummary[] }>({
        method: "GET",
        path: "/v1/saves",
        auth: true,
      });
      return Array.isArray(res.slots) ? res.slots : [];
    },

    async get(slotKey: string): Promise<CloudSaveSlot> {
      const safeKey = validateSlotKey(slotKey);
      const res = await deps.transport.requestJsonWithRawText<CloudSaveSlot>({
        method: "GET",
        path: `/v1/saves/${encodeURIComponent(safeKey)}`,
        auth: true,
      });
      return attachRawPayload(res.data, res.rawText);
    },

    async put(
      slotKey: string,
      payload: Readonly<Record<string, unknown>> | string,
      expectedRevision?: number,
    ): Promise<CloudSaveSlot> {
      if (typeof payload === "string") {
        return putRawImpl(slotKey, payload, expectedRevision);
      }
      const safeKey = validateSlotKey(slotKey);
      if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
        throw new OgsValidationError("Cloud save payload must be a JSON object.");
      }
      if (
        expectedRevision !== undefined &&
        (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0)
      ) {
        throw new OgsValidationError("expectedRevision must be a non-negative integer.");
      }
      const body: Record<string, unknown> = { payload };
      if (expectedRevision !== undefined) {
        body.expected_revision = expectedRevision;
      }
      const res = await deps.transport.requestJsonWithRawText<CloudSaveSlot>({
        method: "PUT",
        path: `/v1/saves/${encodeURIComponent(safeKey)}`,
        auth: true,
        body,
      });
      return attachRawPayload(res.data, res.rawText);
    },

    putRaw: putRawImpl,

    async delete(slotKey: string): Promise<void> {
      const safeKey = validateSlotKey(slotKey);
      await deps.transport.requestJson<void>({
        method: "DELETE",
        path: `/v1/saves/${encodeURIComponent(safeKey)}`,
        auth: true,
      });
    },
  };
}

export function createCatalogNamespace(deps: GameServicesDeps): OgsCatalogNamespace {
  return {
    async listItems(options?: {
      readonly locale?: string;
      readonly buildProfile?: string;
    }): Promise<CatalogItemsResponse> {
      const bp = resolveCatalogBuildProfile(deps.buildProfile, options?.buildProfile);
      const res = await deps.transport.requestJson<CatalogItemsResponse>({
        method: "GET",
        path: "/v1/catalog/items",
        auth: true,
        query: {
          locale: options?.locale ?? deps.defaultLocale,
          buildProfile: bp,
        },
      });
      validateCatalogItems(res.items, "catalog.items");
      return res;
    },
  };
}

export function createLiveOpsNamespace(deps: GameServicesDeps): OgsLiveOpsNamespace {
  return {
    async getOffers(options?: {
      readonly locale?: string;
      readonly buildProfile?: string;
    }): Promise<LiveOpsOffersResponse> {
      const bp = resolveCatalogBuildProfile(deps.buildProfile, options?.buildProfile);
      const res = await deps.transport.requestJson<LiveOpsOffersResponse>({
        method: "GET",
        path: "/v1/liveops/offers",
        auth: true,
        query: {
          locale: options?.locale ?? deps.defaultLocale,
          buildProfile: bp,
        },
      });
      validateCatalogItems(res.offers, "liveops.offers");
      if (res.checkin && Array.isArray(res.checkin.days)) {
        for (let i = 0; i < res.checkin.days.length; i++) {
          validateRewards(res.checkin.days[i].rewards, `liveops.checkin.days[${i}].rewards`);
        }
      }
      return res;
    },

    async claimCheckin(day: number, cycleKey?: string): Promise<ClaimCheckinResponse> {
      if (!Number.isInteger(day) || day < 1) {
        throw new OgsValidationError("day must be a positive integer (>= 1).");
      }
      const body: Record<string, unknown> = { day };
      if (cycleKey && cycleKey.trim().length > 0) {
        body.cycle_key = cycleKey.trim();
      }
      const res = await deps.transport.requestJson<ClaimCheckinResponse>({
        method: "POST",
        path: "/v1/liveops/checkin/claim",
        auth: true,
        body,
      });
      validateRewards(res.rewards, "liveops.checkin.rewards");
      return res;
    },

    async redeemPromo(code: string): Promise<RedeemPromoResponse> {
      const trimmed = code.trim();
      if (trimmed.length < PROMO_CODE_MIN_LEN || trimmed.length > PROMO_CODE_MAX_LEN) {
        throw new OgsValidationError(
          `Promo code must be between ${PROMO_CODE_MIN_LEN} and ${PROMO_CODE_MAX_LEN} characters.`,
        );
      }
      const res = await deps.transport.requestJson<RedeemPromoResponse>({
        method: "POST",
        path: "/v1/liveops/promo/redeem",
        auth: true,
        body: { code: trimmed },
      });
      validateRewards(res.rewards, "liveops.promo.rewards");
      return res;
    },
  };
}

export function createMailNamespace(deps: GameServicesDeps): OgsMailNamespace {
  return {
    async list(limit?: number): Promise<readonly MailMessage[]> {
      if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 50)) {
        throw new OgsValidationError("limit must be an integer between 1 and 50.");
      }
      const res = await deps.transport.requestJson<{ readonly items: readonly MailMessage[] }>({
        method: "GET",
        path: "/v1/mail",
        auth: true,
        query: limit !== undefined ? { limit: String(limit) } : undefined,
      });
      const items = Array.isArray(res.items) ? res.items : [];
      for (let i = 0; i < items.length; i++) {
        validateRewards(items[i].attachments, `mail[${i}].attachments`);
      }
      return items;
    },

    async markRead(mailId: string): Promise<MailMessage> {
      const safeId = mailId.trim();
      if (!safeId) {
        throw new OgsValidationError("mailId is required.");
      }
      const msg = await deps.transport.requestJson<MailMessage>({
        method: "POST",
        path: `/v1/mail/${encodeURIComponent(safeId)}/read`,
        auth: true,
      });
      validateRewards(msg.attachments, "mail.attachments");
      return msg;
    },

    async claim(mailId: string): Promise<ClaimMailResponse> {
      const safeId = mailId.trim();
      if (!safeId) {
        throw new OgsValidationError("mailId is required.");
      }
      const res = await deps.transport.requestJson<ClaimMailResponse>({
        method: "POST",
        path: `/v1/mail/${encodeURIComponent(safeId)}/claim`,
        auth: true,
      });
      validateRewards(res.rewards, "mail.claim.rewards");
      return res;
    },
  };
}

export function createLeaderboardsNamespace(deps: GameServicesDeps): OgsLeaderboardsNamespace {
  return {
    async submit(
      boardKey: string,
      score: number,
      durationSec: number,
      options?: SubmitScoreOptions,
    ): Promise<SubmitScoreResponse> {
      const safeKey = validateBoardKey(boardKey);
      if (!Number.isSafeInteger(score) || score < 0) {
        throw new OgsValidationError("score must be a non-negative safe integer.");
      }
      if (!Number.isSafeInteger(durationSec) || durationSec < 0) {
        throw new OgsValidationError("durationSec must be a non-negative safe integer.");
      }
      const body: Record<string, unknown> = {
        score,
        duration_sec: durationSec,
      };
      if (options?.season_id) body.season_id = options.season_id;
      if (options?.nonce) body.nonce = options.nonce;
      if (options?.proof_hmac) body.proof_hmac = options.proof_hmac;
      if (options?.metadata) body.metadata = options.metadata;

      return deps.transport.requestJson<SubmitScoreResponse>({
        method: "POST",
        path: `/v1/leaderboards/${encodeURIComponent(safeKey)}/submit`,
        auth: true,
        body,
      });
    },

    async get(
      boardKey: string,
      options?: {
        readonly season?: string;
        readonly limit?: number;
        readonly aroundMe?: boolean;
      },
    ): Promise<LeaderboardResponse> {
      const safeKey = validateBoardKey(boardKey);
      if (
        options?.limit !== undefined &&
        (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100)
      ) {
        throw new OgsValidationError("limit must be an integer between 1 and 100.");
      }
      return deps.transport.requestJson<LeaderboardResponse>({
        method: "GET",
        path: `/v1/leaderboards/${encodeURIComponent(safeKey)}`,
        auth: true,
        query: {
          season: options?.season,
          limit: options?.limit !== undefined ? String(options.limit) : undefined,
          aroundMe: options?.aroundMe ? "true" : undefined,
        },
      });
    },
  };
}

export function createArtNamespace(deps: GameServicesDeps): OgsArtNamespace {
  return {
    async getActiveManifest(
      gameSlug?: string,
      options?: OgsManifestFacadeOptions,
    ): Promise<ArtManifestResult> {
      const slug = resolveSlug(gameSlug, deps.defaultGameSlug);
      const res = await deps.fetchManifest(slug, options);
      const cachedCfg = deps.getCachedRuntimeConfig();
      return {
        art: res.data.art,
        manifestUrls: cachedCfg?.manifestUrls,
        configHash: res.data.config_hash,
        etag: res.etag,
        locale: res.data.locale,
        notModified: res.notModified,
      };
    },
  };
}

export function createFontsNamespace(deps: GameServicesDeps): OgsFontsNamespace {
  return {
    async getLocaleFont(
      locale?: string,
      gameSlug?: string,
      options?: Omit<OgsManifestFacadeOptions, "locale">,
    ): Promise<LocaleFontsResult> {
      const slug = resolveSlug(gameSlug, deps.defaultGameSlug);
      const res = await deps.fetchManifest(slug, {
        ...options,
        locale: locale ?? deps.defaultLocale,
      });
      const cachedCfg = deps.getCachedRuntimeConfig();
      return {
        fonts: res.data.fonts,
        manifestUrl: cachedCfg?.manifestUrls.fonts,
        configHash: res.data.config_hash,
        etag: res.etag,
        locale: res.data.locale,
        notModified: res.notModified,
      };
    },
  };
}

export function createI18nNamespace(deps: GameServicesDeps): OgsI18nNamespace {
  const fetchJsonDict = async (urlStr: string): Promise<Record<string, string>> => {
    validateHttpsUrl(urlStr, {
      allowInsecureLocalhost: deps.allowInsecureLocalhost,
      label: "i18n bundle URL",
    });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), deps.timeoutMs);
    try {
      const resp = await deps.fetchImpl(urlStr, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!resp.ok) {
        return {};
      }
      const parsed = (await resp.json()) as unknown;
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {};
      }
      const out: Record<string, string> = {};
      const entries = Object.entries(parsed as Record<string, unknown>);
      for (let i = 0; i < entries.length; i++) {
        const [k, v] = entries[i];
        if (typeof v === "string") {
          out[k] = v;
        } else if (v !== null && v !== undefined) {
          out[k] = String(v);
        }
      }
      return out;
    } catch {
      return {};
    } finally {
      clearTimeout(timer);
    }
  };

  return {
    async loadBundle(
      locale?: string,
      gameSlug?: string,
      options?: Omit<OgsManifestFacadeOptions, "locale">,
    ): Promise<I18nBundleResult> {
      const slug = resolveSlug(gameSlug, deps.defaultGameSlug);
      const res = await deps.fetchManifest(slug, {
        ...options,
        locale: locale ?? deps.defaultLocale,
      });
      const cachedCfg = deps.getCachedRuntimeConfig();
      const targetUrl = res.data.i18n || cachedCfg?.manifestUrls.i18n || "";
      const dict = targetUrl ? await fetchJsonDict(targetUrl) : {};
      return {
        i18n: dict,
        manifestUrl: targetUrl || undefined,
        configHash: res.data.config_hash,
        etag: res.etag,
        locale: res.data.locale,
        notModified: res.notModified,
      };
    },
  };
}

export function createAnalyticsNamespace(deps: GameServicesDeps): OgsAnalyticsNamespace {
  const consecutive5xxByEvent = new WeakMap<OgsTelemetryEvent, number>();

  return {
    track(eventName: string, props?: Readonly<Record<string, unknown>>): OgsTelemetryEvent | null {
      return deps.telemetry.track(eventName, props);
    },

    async flush(options?: { readonly sessionId?: string }): Promise<AnalyticsIngestResponse> {
      const toInput = (ev: OgsTelemetryEvent): AnalyticsEventInput => ({
        name: ev.event,
        props: ev.props,
        client_ts: Math.floor(ev.timestamp_ms / 1000),
        ...(options?.sessionId ? { session_id: options.sessionId } : {}),
      });

      const splitBySize = (items: readonly OgsTelemetryEvent[]): OgsTelemetryEvent[][] => {
        const chunks: OgsTelemetryEvent[][] = [];
        let current: OgsTelemetryEvent[] = [];
        let currentBytes = 13; // '{"events":[]}'
        for (let i = 0; i < items.length; i++) {
          const ev = items[i];
          const serialized = JSON.stringify(toInput(ev));
          const evBytes = utf8ByteLength(serialized);
          // Drop single events that alone exceed the safe batch byte cap so they never poison the queue.
          if (13 + evBytes > MAX_ANALYTICS_BATCH_BYTES) {
            continue;
          }
          const sep = current.length > 0 ? 1 : 0;
          if (
            current.length >= MAX_ANALYTICS_BATCH_SIZE ||
            (current.length > 0 && currentBytes + sep + evBytes > MAX_ANALYTICS_BATCH_BYTES)
          ) {
            chunks.push(current);
            current = [ev];
            currentBytes = 13 + evBytes;
          } else {
            current.push(ev);
            currentBytes += sep + evBytes;
          }
        }
        if (current.length > 0) {
          chunks.push(current);
        }
        return chunks;
      };

      let totalAccepted = 0;
      let anyChunkSucceeded = false;
      const countedInFlush = new WeakSet<OgsTelemetryEvent>();
      const held500Events: OgsTelemetryEvent[] = [];
      let last500Error: unknown = null;

      const sendChunk = async (
        chunk: readonly OgsTelemetryEvent[],
        remainingChunks: readonly (readonly OgsTelemetryEvent[])[],
      ): Promise<void> => {
        const events = chunk.map(toInput);
        try {
          const resp = await deps.transport.requestJson<AnalyticsIngestResponse>({
            method: "POST",
            path: "/v1/analytics/events",
            auth: true,
            body: { events },
          });
          anyChunkSucceeded = true;
          for (let i = 0; i < chunk.length; i++) {
            consecutive5xxByEvent.delete(chunk[i]);
          }
          totalAccepted += typeof resp.accepted === "number" ? resp.accepted : chunk.length;
        } catch (err) {
          // NEVER bisect on 502/503/504 (gateway/outage statuses): requeue immediately with 1 request per flush.
          if (isServer500PoisonCandidate(err)) {
            last500Error = err;
            let maxAttempts = 0;
            for (let i = 0; i < chunk.length; i++) {
              const ev = chunk[i];
              let count = consecutive5xxByEvent.get(ev) ?? 0;
              // Count at most ONE attempt per flush per event (never per bisect recursion level).
              if (!countedInFlush.has(ev)) {
                countedInFlush.add(ev);
                count += 1;
                consecutive5xxByEvent.set(ev, count);
              }
              if (count > maxAttempts) {
                maxAttempts = count;
              }
            }
            if (maxAttempts < MAX_ANALYTICS_5XX_RETRIES_BEFORE_BISECT) {
              const toRequeue: OgsTelemetryEvent[] = [...held500Events, ...chunk];
              for (let j = 0; j < remainingChunks.length; j++) {
                toRequeue.push(...remainingChunks[j]);
              }
              deps.telemetry.requeueFront(toRequeue);
              throw err;
            }
            if (chunk.length > 1) {
              const mid = Math.floor(chunk.length / 2);
              const left = chunk.slice(0, mid);
              const right = chunk.slice(mid);
              await sendChunk(left, [right, ...remainingChunks]);
              await sendChunk(right, remainingChunks);
              return;
            }
            // Single 500-failing event: hold until flush proves server is healthy (anyChunkSucceeded == true).
            if (anyChunkSucceeded) {
              consecutive5xxByEvent.delete(chunk[0]);
            } else {
              held500Events.push(chunk[0]);
            }
            return;
          }
          if (isTransientAnalyticsError(err)) {
            const toRequeue: OgsTelemetryEvent[] = [
              ...held500Events,
              ...chunk,
            ];
            for (let j = 0; j < remainingChunks.length; j++) {
              toRequeue.push(...remainingChunks[j]);
            }
            deps.telemetry.requeueFront(toRequeue);
            throw err;
          }
          // Only bisect on payload-level client rejections (400/413/422); drop directly on 403/404 to avoid bisect storms.
          if (chunk.length > 1 && isBisectableAnalyticsError(err)) {
            const mid = Math.floor(chunk.length / 2);
            const left = chunk.slice(0, mid);
            const right = chunk.slice(mid);
            await sendChunk(left, [right, ...remainingChunks]);
            await sendChunk(right, remainingChunks);
          }
        }
      };

      while (deps.telemetry.pendingCount() > 0) {
        const taken = deps.telemetry.takeBatch(MAX_ANALYTICS_BATCH_SIZE);
        if (taken.length === 0) {
          break;
        }
        const chunks = splitBySize(taken);
        for (let i = 0; i < chunks.length; i++) {
          await sendChunk(chunks[i], chunks.slice(i + 1));
        }
      }
      if (held500Events.length > 0) {
        if (anyChunkSucceeded) {
          // Mid-bisect recovery guard: retry each earlier held single event ONCE while the server is healthy.
          // Deliver it if it succeeds; drop ONLY if it still returns 500 on this single-event retry.
          for (let i = 0; i < held500Events.length; i++) {
            const ev = held500Events[i];
            try {
              const resp = await deps.transport.requestJson<AnalyticsIngestResponse>({
                method: "POST",
                path: "/v1/analytics/events",
                auth: true,
                body: { events: [toInput(ev)] },
              });
              consecutive5xxByEvent.delete(ev);
              totalAccepted += typeof resp.accepted === "number" ? resp.accepted : 1;
            } catch (retryErr) {
              if (isServer500PoisonCandidate(retryErr)) {
                consecutive5xxByEvent.delete(ev);
              } else if (isTransientAnalyticsError(retryErr)) {
                deps.telemetry.requeueFront(held500Events.slice(i));
                throw retryErr;
              } else {
                consecutive5xxByEvent.delete(ev);
              }
            }
          }
        } else {
          // Full 500 outage (zero chunks succeeded): requeue ALL held events without dropping any and throw.
          deps.telemetry.requeueFront(held500Events);
          throw last500Error;
        }
      }
      return { accepted: totalAccepted };
    },

    pendingCount(): number {
      return deps.telemetry.pendingCount();
    },

    onError(listener: (report: OgsErrorReport) => void): () => void {
      return deps.telemetry.onError(listener);
    },

    reportError(error: unknown, context?: Readonly<Record<string, unknown>>): OgsErrorReport {
      return deps.telemetry.reportError(error, context);
    },
  };
}
