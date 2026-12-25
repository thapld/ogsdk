import { OgsPolicyError, OgsValidationError } from "./errors.ts";
import type { OgsHttpTransport } from "./http.ts";
import type {
  OgsOtaClient,
  OtaBundleType,
  OtaChannel,
  OtaManifestResponse,
  OtaPlatform,
  OtaStateStorage,
} from "./ota.ts";
import { compareSemver } from "./ota.ts";
import type { OgsRuntimePlatform, OgsSession } from "./types.ts";
import { validateGameSlug } from "./validators.ts";

export type LobbyLaunchMode =
  | "WEB_BUNDLE"
  | "WEB_URL"
  | "UNITY_ADDRESSABLES"
  | "COCOS_BUNDLE"
  | "NATIVE"
  | (string & {});

export type LobbyReleaseType = "MULTI_GAME_PORTAL" | "STANDALONE_GAME" | (string & {});

export interface LobbyGameSummary {
  readonly gameSlug: string;
  readonly title: string;
  readonly subtitle: string;
  readonly description: string;
  readonly coverUrl: string;
  readonly iconUrl: string;
  readonly bannerUrl: string;
  readonly previewVideoUrl: string;
  readonly category: string;
  readonly tags: readonly string[];
  readonly badges: readonly string[];
  readonly sortOrder: number;
  readonly maintenance: boolean;
  readonly maintenanceMessage: string;
  readonly minNativeVersion: string;
  readonly launchMode: LobbyLaunchMode;
  readonly assetVariant: string;
  readonly assetVersion: string;
  readonly configHash: string;
}

export interface LobbyCatalog {
  readonly tenantId: string;
  readonly appId: string;
  readonly platform: string;
  readonly buildProfile: string;
  readonly locale: string;
  readonly releaseType: LobbyReleaseType;
  readonly displayName: string;
  readonly portalEndpoints: Readonly<Record<string, unknown>>;
  readonly portalTheme: Readonly<Record<string, unknown>>;
  readonly banners: readonly Readonly<Record<string, unknown>>[];
  readonly authMethods: readonly string[];
  readonly configHash: string;
  readonly games: readonly LobbyGameSummary[];
  readonly etag?: string;
  readonly notModified?: boolean;
}

export interface GameLaunchAssets {
  readonly cdnBaseUrl?: string;
  readonly assetVariant?: string;
  readonly manifestUrls?: Readonly<Record<string, unknown>>;
  readonly art?: Readonly<Record<string, unknown>>;
  readonly fonts?: Readonly<Record<string, unknown>> | readonly unknown[];
  readonly i18n?: Readonly<Record<string, unknown>> | string;
  readonly audio?: Readonly<Record<string, unknown>>;
  readonly theme?: Readonly<Record<string, unknown>>;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface GameLaunchEndpoints {
  readonly apiUrl?: string;
  readonly wsUrl?: string;
  readonly eventFeedUrl?: string;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface GameLaunchSpec {
  readonly tenantId: string;
  readonly appId: string;
  readonly gameSlug: string;
  readonly platform: string;
  readonly buildProfile: string;
  readonly locale: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly assets: GameLaunchAssets;
  readonly endpoints: GameLaunchEndpoints;
  readonly customMeta: Readonly<Record<string, unknown>>;
  readonly launchMode: LobbyLaunchMode;
  readonly maintenance: boolean;
  readonly maintenanceMessage: string;
  readonly minNativeVersion: string;
  readonly assetVariant: string;
  readonly assetVersion: string;
  readonly configHash: string;
  readonly otaBundle?: OtaManifestResponse;
  readonly etag?: string;
}

export type LobbyPreparePhase = "manifest" | "verify" | "download" | "activate" | "ready";

export interface LobbyPrepareProgress {
  readonly phase: LobbyPreparePhase;
  readonly downloadedBytes: number;
  readonly totalBytes: number;
  readonly percent: number;
}

export interface InstalledGameRecord {
  readonly gameSlug: string;
  readonly appId: string;
  readonly version: string;
  readonly pointerVersion: number;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly localBundlePath: string;
  readonly installedAt: string;
}

export interface PreparedGameContext {
  readonly gameSlug: string;
  readonly launchSpec: GameLaunchSpec;
  readonly assets: GameLaunchAssets;
  readonly endpoints: GameLaunchEndpoints;
  readonly accessToken?: string;
  readonly localBundlePath?: string;
  readonly installedVersion?: string;
  readonly fromCache: boolean;
  readonly maintenance: boolean;
}

export interface LobbyCatalogOptions {
  readonly platform?: OgsRuntimePlatform;
  readonly locale?: string;
  readonly cachedETag?: string;
}

export interface LobbyLaunchSpecOptions {
  readonly platform?: OgsRuntimePlatform;
  readonly locale?: string;
  readonly channel?: OtaChannel;
  readonly bundleType?: OtaBundleType;
  readonly bundleVersion?: string;
  readonly nativeVersion?: string;
}

export interface LobbyPrepareGameOptions {
  readonly onProgress?: (progress: LobbyPrepareProgress) => void;
  readonly platform?: OgsRuntimePlatform;
  readonly channel?: OtaChannel;
  readonly bundleType?: OtaBundleType;
  readonly nativeVersion?: string;
  readonly locale?: string;
  readonly requireSignature?: boolean;
}

/**
 * Pluggable per-game bundle & metadata cache store for `ogsdk.lobby`.
 * Browser apps may supply a Cache API / IndexedDB adapter; defaults to an in-memory + optional metadata storage store.
 */
export interface OgsLobbyCacheStore {
  getRecord(appId: string, gameSlug: string): Promise<InstalledGameRecord | null> | InstalledGameRecord | null;
  listRecords(appId: string): Promise<readonly InstalledGameRecord[]> | readonly InstalledGameRecord[];
  saveBundle(
    appId: string,
    gameSlug: string,
    record: InstalledGameRecord,
    bundleBytes: Uint8Array,
  ): Promise<string> | string;
  getBundleBytes?(appId: string, gameSlug: string): Promise<Uint8Array | null> | Uint8Array | null;
  deleteGame(appId: string, gameSlug: string): Promise<void> | void;
}

export class InMemoryLobbyCacheStore implements OgsLobbyCacheStore {
  private readonly records = new Map<string, InstalledGameRecord>();
  private readonly blobs = new Map<string, Uint8Array>();
  private readonly metadataStorage?: OtaStateStorage;

  constructor(metadataStorage?: OtaStateStorage) {
    this.metadataStorage = metadataStorage;
  }

  private key(appId: string, gameSlug: string): string {
    return `${appId}:${gameSlug}`;
  }

  private indexStorageKey(appId: string): string {
    return `ogs_lobby_installed:${appId}`;
  }

  private hydrateFromStorage(appId: string): void {
    if (!this.metadataStorage) return;
    try {
      const raw = this.metadataStorage.getItem(this.indexStorageKey(appId));
      if (!raw) return;
      const parsed = JSON.parse(raw) as InstalledGameRecord[];
      if (!Array.isArray(parsed)) return;
      for (let i = 0; i < parsed.length; i++) {
        const rec = parsed[i];
        if (rec && typeof rec.gameSlug === "string" && typeof rec.version === "string") {
          const k = this.key(appId, rec.gameSlug);
          if (!this.records.has(k)) {
            this.records.set(k, rec);
          }
        }
      }
    } catch {
      // Ignore corrupt non-sensitive cache index.
    }
  }

  private persistIndex(appId: string): void {
    if (!this.metadataStorage) return;
    const list: InstalledGameRecord[] = [];
    const prefix = `${appId}:`;
    this.records.forEach((rec, k) => {
      if (k.indexOf(prefix) === 0) {
        list.push(rec);
      }
    });
    try {
      this.metadataStorage.setItem(this.indexStorageKey(appId), JSON.stringify(list));
    } catch {
      // Ignore storage quota failures cleanly.
    }
  }

  getRecord(appId: string, gameSlug: string): InstalledGameRecord | null {
    this.hydrateFromStorage(appId);
    return this.records.get(this.key(appId, gameSlug)) ?? null;
  }

  listRecords(appId: string): readonly InstalledGameRecord[] {
    this.hydrateFromStorage(appId);
    const out: InstalledGameRecord[] = [];
    const prefix = `${appId}:`;
    this.records.forEach((rec, k) => {
      if (k.indexOf(prefix) === 0) {
        out.push(rec);
      }
    });
    out.sort((a, b) => (a.gameSlug < b.gameSlug ? -1 : a.gameSlug > b.gameSlug ? 1 : 0));
    return out;
  }

  saveBundle(
    appId: string,
    gameSlug: string,
    record: InstalledGameRecord,
    bundleBytes: Uint8Array,
  ): string {
    const k = this.key(appId, gameSlug);
    const path = record.localBundlePath || `ogs-cache://${appId}/${gameSlug}/${record.version}`;
    const storedRecord: InstalledGameRecord = { ...record, localBundlePath: path };
    this.records.set(k, storedRecord);
    this.blobs.set(k, new Uint8Array(bundleBytes));
    this.persistIndex(appId);
    return path;
  }

  getBundleBytes(appId: string, gameSlug: string): Uint8Array | null {
    return this.blobs.get(this.key(appId, gameSlug)) ?? null;
  }

  deleteGame(appId: string, gameSlug: string): void {
    const k = this.key(appId, gameSlug);
    this.records.delete(k);
    this.blobs.delete(k);
    this.persistIndex(appId);
  }
}

export interface OgsLobbyNamespace {
  getCatalog(options?: LobbyCatalogOptions): Promise<LobbyCatalog>;
  getLaunchSpec(gameSlug: string, options?: LobbyLaunchSpecOptions): Promise<GameLaunchSpec>;
  prepareGame(gameSlug: string, options?: LobbyPrepareGameOptions): Promise<PreparedGameContext>;
  getInstalledGames(): Promise<readonly InstalledGameRecord[]>;
  clearGameCache(gameSlug: string): Promise<void>;
}

export interface LobbyNamespaceDeps {
  readonly transport: OgsHttpTransport;
  readonly ota: OgsOtaClient;
  readonly appId: string;
  readonly tenantId?: string;
  readonly buildProfile: string;
  readonly defaultPlatform: OgsRuntimePlatform;
  readonly defaultLocale: string;
  readonly nativeVersion: string;
  readonly getSession: () => OgsSession | null;
  readonly cacheStore?: OgsLobbyCacheStore;
  readonly metadataStorage?: OtaStateStorage;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asString(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function asStringArray(v: unknown): readonly string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (let i = 0; i < v.length; i++) {
    if (typeof v[i] === "string") {
      out.push(v[i]);
    }
  }
  return out;
}

function mapPlatformToOtaPlatform(platform: OgsRuntimePlatform): OtaPlatform {
  switch (platform) {
    case "IOS":
      return "ios";
    case "ANDROID":
      return "android";
    case "UNITY_IOS":
      return "unity_ios";
    case "UNITY_ANDROID":
      return "unity_android";
    default:
      return "web";
  }
}

function normalizeGameSummary(raw: unknown): LobbyGameSummary {
  const r = asRecord(raw);
  return {
    gameSlug: asString(r.game_slug ?? r.gameSlug),
    title: asString(r.title),
    subtitle: asString(r.subtitle),
    description: asString(r.description),
    coverUrl: asString(r.cover_url ?? r.coverUrl),
    iconUrl: asString(r.icon_url ?? r.iconUrl),
    bannerUrl: asString(r.banner_url ?? r.bannerUrl),
    previewVideoUrl: asString(r.preview_video_url ?? r.previewVideoUrl),
    category: asString(r.category),
    tags: asStringArray(r.tags),
    badges: asStringArray(r.badges),
    sortOrder: typeof r.sort_order === "number" ? r.sort_order : typeof r.sortOrder === "number" ? r.sortOrder : 0,
    maintenance: Boolean(r.maintenance),
    maintenanceMessage: asString(r.maintenance_message ?? r.maintenanceMessage),
    minNativeVersion: asString(r.min_native_version ?? r.minNativeVersion),
    launchMode: asString(r.launch_mode ?? r.launchMode, "WEB_BUNDLE"),
    assetVariant: asString(r.asset_variant ?? r.assetVariant),
    assetVersion: asString(r.asset_version ?? r.assetVersion),
    configHash: asString(r.config_hash ?? r.configHash),
  };
}

function normalizeLobbyCatalog(raw: unknown, etag?: string, notModified?: boolean): LobbyCatalog {
  const r = asRecord(raw);
  const rawGames = Array.isArray(r.games) ? r.games : [];
  const games: LobbyGameSummary[] = [];
  for (let i = 0; i < rawGames.length; i++) {
    games.push(normalizeGameSummary(rawGames[i]));
  }
  const rawBanners = Array.isArray(r.banners) ? r.banners : [];
  const banners: Record<string, unknown>[] = [];
  for (let i = 0; i < rawBanners.length; i++) {
    banners.push(asRecord(rawBanners[i]));
  }
  return {
    tenantId: asString(r.tenant_id ?? r.tenantId),
    appId: asString(r.app_id ?? r.appId),
    platform: asString(r.platform),
    buildProfile: asString(r.build_profile ?? r.buildProfile),
    locale: asString(r.locale),
    releaseType: asString(r.release_type ?? r.releaseType, "MULTI_GAME_PORTAL"),
    displayName: asString(r.display_name ?? r.displayName),
    portalEndpoints: asRecord(r.portal_endpoints ?? r.portalEndpoints),
    portalTheme: asRecord(r.portal_theme ?? r.portalTheme),
    banners,
    authMethods: asStringArray(r.auth_methods ?? r.authMethods),
    configHash: asString(r.config_hash ?? r.configHash),
    games,
    ...(etag ? { etag } : {}),
    ...(notModified !== undefined ? { notModified } : {}),
  };
}

function normalizeAssets(raw: unknown): GameLaunchAssets {
  const r = asRecord(raw);
  const manifestUrlsRaw = r.manifest_urls ?? r.manifestUrls;
  return {
    cdnBaseUrl: typeof (r.cdn_base_url ?? r.cdnBaseUrl) === "string"
      ? String(r.cdn_base_url ?? r.cdnBaseUrl)
      : undefined,
    assetVariant: typeof (r.asset_variant ?? r.assetVariant) === "string"
      ? String(r.asset_variant ?? r.assetVariant)
      : undefined,
    manifestUrls: manifestUrlsRaw && typeof manifestUrlsRaw === "object"
      ? asRecord(manifestUrlsRaw)
      : undefined,
    art: r.art && typeof r.art === "object" ? asRecord(r.art) : undefined,
    fonts: r.fonts && typeof r.fonts === "object"
      ? (Array.isArray(r.fonts) ? (r.fonts as readonly unknown[]) : asRecord(r.fonts))
      : undefined,
    i18n: typeof r.i18n === "string"
      ? r.i18n
      : r.i18n && typeof r.i18n === "object"
        ? asRecord(r.i18n)
        : undefined,
    audio: r.audio && typeof r.audio === "object" ? asRecord(r.audio) : undefined,
    theme: r.theme && typeof r.theme === "object" ? asRecord(r.theme) : undefined,
    raw: r,
  };
}

function normalizeEndpoints(raw: unknown): GameLaunchEndpoints {
  const r = asRecord(raw);
  return {
    apiUrl: typeof (r.api_url ?? r.apiUrl) === "string" ? String(r.api_url ?? r.apiUrl) : undefined,
    wsUrl: typeof (r.ws_url ?? r.wsUrl) === "string" ? String(r.ws_url ?? r.wsUrl) : undefined,
    eventFeedUrl: typeof (r.event_feed_url ?? r.eventFeedUrl) === "string"
      ? String(r.event_feed_url ?? r.eventFeedUrl)
      : undefined,
    raw: r,
  };
}

function normalizeLaunchSpec(raw: unknown, etag?: string): GameLaunchSpec {
  const r = asRecord(raw);
  const assets = normalizeAssets(r.assets);
  const otaRaw = r.ota_bundle ?? r.otaBundle;
  const otaBundle =
    otaRaw && typeof otaRaw === "object" && !Array.isArray(otaRaw)
      ? (otaRaw as OtaManifestResponse)
      : undefined;
  return {
    tenantId: asString(r.tenant_id ?? r.tenantId),
    appId: asString(r.app_id ?? r.appId),
    gameSlug: asString(r.game_slug ?? r.gameSlug),
    platform: asString(r.platform),
    buildProfile: asString(r.build_profile ?? r.buildProfile),
    locale: asString(r.locale),
    metadata: asRecord(r.metadata),
    assets,
    endpoints: normalizeEndpoints(r.endpoints),
    customMeta: asRecord(r.custom_meta ?? r.customMeta),
    launchMode: asString(r.launch_mode ?? r.launchMode, "WEB_BUNDLE"),
    maintenance: Boolean(r.maintenance),
    maintenanceMessage: asString(r.maintenance_message ?? r.maintenanceMessage),
    minNativeVersion: asString(r.min_native_version ?? r.minNativeVersion),
    assetVariant: asString(r.asset_variant ?? r.assetVariant ?? assets.assetVariant),
    assetVersion: asString(r.asset_version ?? r.assetVersion),
    configHash: asString(r.config_hash ?? r.configHash),
    ...(otaBundle ? { otaBundle } : {}),
    ...(etag ? { etag } : {}),
  };
}

function isNewerOtaBundle(installed: InstalledGameRecord | null, incoming: OtaManifestResponse): boolean {
  if (!installed) {
    return true;
  }
  const incomingPtr = typeof incoming.pointer_version === "number" ? incoming.pointer_version : 0;
  if (incomingPtr > installed.pointerVersion) {
    return true;
  }
  if (incoming.sha256 && installed.sha256 && incoming.sha256.toLowerCase() !== installed.sha256.toLowerCase()) {
    return true;
  }
  try {
    return compareSemver(incoming.version, installed.version) > 0;
  } catch {
    return incoming.version !== installed.version;
  }
}

export function createLobbyNamespace(deps: LobbyNamespaceDeps): OgsLobbyNamespace {
  const cacheStore: OgsLobbyCacheStore =
    deps.cacheStore ?? new InMemoryLobbyCacheStore(deps.metadataStorage);

  const getCatalog = async (options?: LobbyCatalogOptions): Promise<LobbyCatalog> => {
    const platform = options?.platform ?? deps.defaultPlatform;
    const locale = options?.locale ?? deps.defaultLocale;
    const cached = await deps.transport.getCachedJson<unknown>({
      path: "/v1/lobby/catalog",
      includeAppKey: true,
      query: {
        platform,
        locale,
      },
      extraHeaders: options?.cachedETag ? { "If-None-Match": options.cachedETag } : undefined,
    });
    return normalizeLobbyCatalog(cached.data, cached.etag, cached.notModified);
  };

  const getLaunchSpec = async (
    gameSlug: string,
    options?: LobbyLaunchSpecOptions,
  ): Promise<GameLaunchSpec> => {
    const safeSlug = validateGameSlug(gameSlug);
    const platform = options?.platform ?? deps.defaultPlatform;
    const locale = options?.locale ?? deps.defaultLocale;
    const cached = await deps.transport.getCachedJson<unknown>({
      path: `/v1/lobby/games/${encodeURIComponent(safeSlug)}/launch`,
      includeAppKey: true,
      query: {
        platform,
        locale,
        channel: options?.channel,
        bundle_type: options?.bundleType,
        bundle_version: options?.bundleVersion,
        native_version: options?.nativeVersion,
      },
    });
    const spec = normalizeLaunchSpec(cached.data, cached.etag);
    if (spec.gameSlug && spec.gameSlug !== safeSlug) {
      throw new OgsValidationError(
        `Launch spec game_slug '${spec.gameSlug}' does not match requested '${safeSlug}'.`,
      );
    }
    return spec;
  };

  const prepareGame = async (
    gameSlug: string,
    options?: LobbyPrepareGameOptions,
  ): Promise<PreparedGameContext> => {
    const safeSlug = validateGameSlug(gameSlug);
    const platform = options?.platform ?? deps.defaultPlatform;
    const locale = options?.locale ?? deps.defaultLocale;
    const nativeVersion = options?.nativeVersion ?? deps.nativeVersion;
    const installed = await cacheStore.getRecord(deps.appId, safeSlug);

    options?.onProgress?.({ phase: "manifest", downloadedBytes: 0, totalBytes: 0, percent: 0 });

    const launchSpec = await getLaunchSpec(safeSlug, {
      platform,
      locale,
      channel: options?.channel ?? "prod",
      bundleType: options?.bundleType ?? "WEB_BUNDLE_ZIP",
      bundleVersion: installed?.version,
      nativeVersion,
    });

    const accessToken = deps.getSession()?.access_token;

    if (launchSpec.maintenance) {
      return {
        gameSlug: safeSlug,
        launchSpec,
        assets: launchSpec.assets,
        endpoints: launchSpec.endpoints,
        ...(accessToken ? { accessToken } : {}),
        ...(installed ? { localBundlePath: installed.localBundlePath, installedVersion: installed.version } : {}),
        fromCache: Boolean(installed),
        maintenance: true,
      };
    }

    const otaBundle = launchSpec.otaBundle;
    if (!otaBundle) {
      options?.onProgress?.({ phase: "ready", downloadedBytes: 0, totalBytes: 0, percent: 100 });
      return {
        gameSlug: safeSlug,
        launchSpec,
        assets: launchSpec.assets,
        endpoints: launchSpec.endpoints,
        ...(accessToken ? { accessToken } : {}),
        ...(installed ? { localBundlePath: installed.localBundlePath, installedVersion: installed.version } : {}),
        fromCache: Boolean(installed),
        maintenance: false,
      };
    }

    // Fail-closed STORE_SAFE profile hygiene & per-game Ed25519 v2 + pointer_version anti-rollback verification.
    options?.onProgress?.({
      phase: "verify",
      downloadedBytes: 0,
      totalBytes: otaBundle.size_bytes ?? 0,
      percent: 0,
    });

    deps.ota.assertBundleTypeAllowed(otaBundle.bundle_type);
    if (otaBundle.build_profile && otaBundle.build_profile !== deps.buildProfile) {
      throw new OgsPolicyError(
        `OTA bundle build_profile '${otaBundle.build_profile}' does not match client profile '${deps.buildProfile}'.`,
      );
    }

    const expectedTenant = deps.tenantId || launchSpec.tenantId || otaBundle.tenant_id;
    const expectedPlatform = mapPlatformToOtaPlatform(platform);

    const verifiedSig = await deps.ota.verifyExternalManifest(otaBundle, {
      tenantId: expectedTenant,
      appId: deps.appId,
      gameSlug: safeSlug,
      platform: expectedPlatform,
      channel: options?.channel ?? otaBundle.channel,
      bundleType: options?.bundleType ?? otaBundle.bundle_type,
      requireSignature: options?.requireSignature ?? true,
    });

    if (!isNewerOtaBundle(installed, otaBundle)) {
      options?.onProgress?.({
        phase: "ready",
        downloadedBytes: installed?.sizeBytes ?? 0,
        totalBytes: installed?.sizeBytes ?? 0,
        percent: 100,
      });
      return {
        gameSlug: safeSlug,
        launchSpec,
        assets: launchSpec.assets,
        endpoints: launchSpec.endpoints,
        ...(accessToken ? { accessToken } : {}),
        localBundlePath: installed?.localBundlePath,
        installedVersion: installed?.version,
        fromCache: true,
        maintenance: false,
      };
    }

    // Download & verify SHA-256 BEFORE activating/committing to local per-game cache!
    const downloaded = await deps.ota.downloadBundle(otaBundle, {
      expectedPlatform,
      expectedChannel: options?.channel ?? otaBundle.channel,
      expectedBundleType: options?.bundleType ?? otaBundle.bundle_type,
      expectedGameSlug: safeSlug,
      requireSignature: options?.requireSignature ?? true,
      currentVersion: installed?.version ?? "0.0.0",
      nativeVersion,
      onProgress: (downloadedBytes, totalBytes) => {
        const pct = totalBytes > 0 ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100)) : 0;
        options?.onProgress?.({
          phase: "download",
          downloadedBytes,
          totalBytes,
          percent: pct,
        });
      },
    });

    options?.onProgress?.({
      phase: "activate",
      downloadedBytes: downloaded.data.byteLength,
      totalBytes: downloaded.data.byteLength,
      percent: 100,
    });

    const record: InstalledGameRecord = {
      gameSlug: safeSlug,
      appId: deps.appId,
      version: otaBundle.version,
      pointerVersion: otaBundle.pointer_version ?? 0,
      sha256: downloaded.sha256,
      sizeBytes: downloaded.data.byteLength,
      localBundlePath: `ogs-cache://${deps.appId}/${safeSlug}/${otaBundle.version}`,
      installedAt: new Date().toISOString(),
    };
    const localBundlePath = await cacheStore.saveBundle(deps.appId, safeSlug, record, downloaded.data);
    deps.ota.commitVerifiedPointerVersion(otaBundle, verifiedSig.signatureVerified, verifiedSig.signatureVersion);

    options?.onProgress?.({
      phase: "ready",
      downloadedBytes: downloaded.data.byteLength,
      totalBytes: downloaded.data.byteLength,
      percent: 100,
    });

    return {
      gameSlug: safeSlug,
      launchSpec,
      assets: launchSpec.assets,
      endpoints: launchSpec.endpoints,
      ...(accessToken ? { accessToken } : {}),
      localBundlePath,
      installedVersion: otaBundle.version,
      fromCache: false,
      maintenance: false,
    };
  };

  const getInstalledGames = async (): Promise<readonly InstalledGameRecord[]> => {
    return await cacheStore.listRecords(deps.appId);
  };

  const clearGameCache = async (gameSlug: string): Promise<void> => {
    const safeSlug = validateGameSlug(gameSlug);
    await cacheStore.deleteGame(deps.appId, safeSlug);
  };

  return {
    getCatalog,
    getLaunchSpec,
    prepareGame,
    getInstalledGames,
    clearGameCache,
  };
}
