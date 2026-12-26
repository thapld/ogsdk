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
import { compareSemver, validateStoreUrl } from "./ota.ts";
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
  readonly bundlePath?: string;
  readonly bundleBytes?: Uint8Array;
  readonly installedVersion?: string;
  readonly installed: boolean;
  readonly fromCache: boolean;
  readonly maintenance: boolean;
  readonly forceStoreUpdate: boolean;
  readonly storeUrl: string;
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
  readonly deviceId?: string;
  readonly openid?: string;
}

export interface LobbyPrepareGameOptions {
  readonly onProgress?: (progress: LobbyPrepareProgress) => void;
  readonly platform?: OgsRuntimePlatform;
  readonly channel?: OtaChannel;
  readonly bundleType?: OtaBundleType;
  readonly nativeVersion?: string;
  readonly locale?: string;
  readonly deviceId?: string;
  readonly openid?: string;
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
  private readonly blobUrls = new Map<string, string>();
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

  private tryCreateBlobUrl(bytes: Uint8Array): string | null {
    if (
      typeof Blob !== "undefined" &&
      typeof URL !== "undefined" &&
      typeof URL.createObjectURL === "function"
    ) {
      try {
        const ab = new ArrayBuffer(bytes.byteLength);
        new Uint8Array(ab).set(bytes);
        return URL.createObjectURL(new Blob([ab], { type: "application/zip" }));
      } catch {
        return null;
      }
    }
    return null;
  }

  private revokeManagedBlobUrl(k: string): void {
    const oldUrl = this.blobUrls.get(k);
    if (!oldUrl) return;
    this.blobUrls.delete(k);
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(oldUrl);
      } catch {
        // Best-effort revoke.
      }
    }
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
      if (k.indexOf(prefix) === 0 && this.blobs.has(k)) {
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
    const k = this.key(appId, gameSlug);
    const rec = this.records.get(k);
    if (!rec) return null;
    // If metadata survived a page reload in otaStateStorage but in-memory bytes are gone,
    // prune the hollow record and report not installed so prepareGame re-downloads cleanly.
    const bytes = this.blobs.get(k);
    if (!bytes || (rec.sizeBytes > 0 && bytes.byteLength === 0)) {
      this.records.delete(k);
      this.revokeManagedBlobUrl(k);
      this.persistIndex(appId);
      return null;
    }
    return rec;
  }

  listRecords(appId: string): readonly InstalledGameRecord[] {
    this.hydrateFromStorage(appId);
    const out: InstalledGameRecord[] = [];
    const staleKeys: string[] = [];
    const prefix = `${appId}:`;
    this.records.forEach((rec, k) => {
      if (k.indexOf(prefix) === 0) {
        const bytes = this.blobs.get(k);
        if (!bytes || (rec.sizeBytes > 0 && bytes.byteLength === 0)) {
          staleKeys.push(k);
        } else {
          out.push(rec);
        }
      }
    });
    if (staleKeys.length > 0) {
      for (let i = 0; i < staleKeys.length; i++) {
        this.records.delete(staleKeys[i]);
        this.revokeManagedBlobUrl(staleKeys[i]);
      }
      this.persistIndex(appId);
    }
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
    const copy = new Uint8Array(bundleBytes);
    this.blobs.set(k, copy);
    this.revokeManagedBlobUrl(k);

    let path = record.localBundlePath;
    if (!path || path.indexOf("ogs-cache://") === 0) {
      const blobUrl = this.tryCreateBlobUrl(copy);
      if (blobUrl) {
        this.blobUrls.set(k, blobUrl);
        path = blobUrl;
      } else {
        path = path || `ogs-cache://${appId}/${gameSlug}/${record.version}`;
      }
    }

    const storedRecord: InstalledGameRecord = { ...record, localBundlePath: path };
    this.records.set(k, storedRecord);
    this.persistIndex(appId);
    return path;
  }

  getBundleBytes(appId: string, gameSlug: string): Uint8Array | null {
    const buf = this.blobs.get(this.key(appId, gameSlug));
    return buf ? new Uint8Array(buf) : null;
  }

  deleteGame(appId: string, gameSlug: string): void {
    const k = this.key(appId, gameSlug);
    this.revokeManagedBlobUrl(k);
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
  readCachedGameBundle(gameSlug: string): Promise<Uint8Array | null>;
  createBundleBlobUrl(gameSlug: string): Promise<string | null>;
  revokeBundleBlobUrl(blobUrl: string): void;
}

export interface LobbyNamespaceDeps {
  readonly transport: OgsHttpTransport;
  readonly ota: OgsOtaClient;
  readonly appId: string;
  readonly tenantId?: string;
  readonly deviceId?: string;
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
  const manualBlobUrlsByGame = new Map<string, Set<string>>();
  const savedPathByGame = new Map<
    string,
    { readonly version: string; readonly sha256: string; readonly path: string }
  >();

  const revokeObjectUrlSafe = (blobUrl: string): void => {
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(blobUrl);
      } catch {
        // Best-effort revoke.
      }
    }
  };

  const revokeManualUrlsForGame = (safeSlug: string): void => {
    const urls = manualBlobUrlsByGame.get(safeSlug);
    if (!urls) return;
    urls.forEach((u) => revokeObjectUrlSafe(u));
    manualBlobUrlsByGame.delete(safeSlug);
  };

  const getVerifiedInstalledRecord = async (
    safeSlug: string,
  ): Promise<{ readonly record: InstalledGameRecord | null; readonly bytes: Uint8Array | null }> => {
    const rec = await cacheStore.getRecord(deps.appId, safeSlug);
    if (!rec) {
      return { record: null, bytes: null };
    }
    if (typeof cacheStore.getBundleBytes === "function") {
      const bytes = await cacheStore.getBundleBytes(deps.appId, safeSlug);
      if (!bytes || (rec.sizeBytes > 0 && bytes.byteLength === 0)) {
        return { record: null, bytes: null };
      }
      return { record: rec, bytes: new Uint8Array(bytes) };
    }
    return { record: rec, bytes: null };
  };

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
    const session = deps.getSession();
    const deviceId = options?.deviceId ?? session?.device_id ?? deps.deviceId;
    const openid = options?.openid ?? session?.openid;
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
        device_id: deviceId,
        openid,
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
    const expectedChannel: OtaChannel = options?.channel ?? "prod";
    const expectedBundleType: OtaBundleType = options?.bundleType ?? "WEB_BUNDLE_ZIP";
    const { record: installed, bytes: installedBytes } = await getVerifiedInstalledRecord(safeSlug);

    options?.onProgress?.({ phase: "manifest", downloadedBytes: 0, totalBytes: 0, percent: 0 });

    const launchSpec = await getLaunchSpec(safeSlug, {
      platform,
      locale,
      channel: expectedChannel,
      bundleType: expectedBundleType,
      bundleVersion: installed?.version,
      nativeVersion,
      deviceId: options?.deviceId,
      openid: options?.openid,
    });

    const accessToken = deps.getSession()?.access_token;

    const resolveInstalledBundlePath = (): string | undefined => {
      if (!installed) {
        return undefined;
      }
      const defaultInstalledPath = `ogs-cache://${deps.appId}/${safeSlug}/${installed.version}`;
      const remembered = savedPathByGame.get(safeSlug);
      const rememberedMatches =
        remembered &&
        remembered.version === installed.version &&
        remembered.sha256.toLowerCase() === installed.sha256.toLowerCase();
      if (installed.localBundlePath && installed.localBundlePath !== defaultInstalledPath) {
        return installed.localBundlePath;
      }
      if (rememberedMatches) {
        return remembered.path;
      }
      return installed.localBundlePath || defaultInstalledPath;
    };
    const currentInstalledPath = resolveInstalledBundlePath();

    if (launchSpec.maintenance) {
      return {
        gameSlug: safeSlug,
        launchSpec,
        assets: launchSpec.assets,
        endpoints: launchSpec.endpoints,
        ...(accessToken ? { accessToken } : {}),
        ...(installed
          ? {
              localBundlePath: currentInstalledPath,
              bundlePath: currentInstalledPath,
              installedVersion: installed.version,
            }
          : {}),
        ...(installedBytes ? { bundleBytes: installedBytes } : {}),
        installed: Boolean(installed),
        fromCache: Boolean(installed),
        maintenance: true,
        forceStoreUpdate: false,
        storeUrl: "",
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
        ...(installed
          ? {
              localBundlePath: currentInstalledPath,
              bundlePath: currentInstalledPath,
              installedVersion: installed.version,
            }
          : {}),
        ...(installedBytes ? { bundleBytes: installedBytes } : {}),
        installed: Boolean(installed),
        fromCache: Boolean(installed),
        maintenance: false,
        forceStoreUpdate: false,
        storeUrl: "",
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
      channel: expectedChannel,
      bundleType: expectedBundleType,
      requireSignature: options?.requireSignature ?? true,
    });

    // Required store update (min_native_version > client nativeVersion): return typed storeUrl
    // AFTER Ed25519 signature verification and BEFORE download URL validation.
    if (otaBundle.force_store_update) {
      const storeUrl = typeof otaBundle.store_url === "string" ? otaBundle.store_url.trim() : "";
      if (storeUrl.length > 0) {
        validateStoreUrl(storeUrl, deps.buildProfile);
      }
      options?.onProgress?.({
        phase: "ready",
        downloadedBytes: 0,
        totalBytes: 0,
        percent: 100,
      });
      return {
        gameSlug: safeSlug,
        launchSpec,
        assets: launchSpec.assets,
        endpoints: launchSpec.endpoints,
        ...(accessToken ? { accessToken } : {}),
        localBundlePath: "",
        bundlePath: "",
        ...(installed ? { installedVersion: installed.version } : {}),
        installed: false,
        fromCache: false,
        maintenance: false,
        forceStoreUpdate: true,
        storeUrl,
      };
    }

    if (!isNewerOtaBundle(installed, otaBundle)) {
      const resolvedBundlePath = resolveInstalledBundlePath();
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
        ...(installed
          ? {
              localBundlePath: resolvedBundlePath,
              bundlePath: resolvedBundlePath,
              installedVersion: installed.version,
            }
          : {}),
        ...(installedBytes ? { bundleBytes: installedBytes } : {}),
        installed: true,
        fromCache: true,
        maintenance: false,
        forceStoreUpdate: false,
        storeUrl: "",
      };
    }

    // Download & verify SHA-256 BEFORE activating/committing to local per-game cache!
    const downloaded = await deps.ota.downloadBundle(otaBundle, {
      expectedPlatform,
      expectedChannel,
      expectedBundleType,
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

    revokeManualUrlsForGame(safeSlug);

    const defaultLocalPath = `ogs-cache://${deps.appId}/${safeSlug}/${otaBundle.version}`;
    const record: InstalledGameRecord = {
      gameSlug: safeSlug,
      appId: deps.appId,
      version: otaBundle.version,
      pointerVersion: otaBundle.pointer_version ?? 0,
      sha256: downloaded.sha256,
      sizeBytes: downloaded.data.byteLength,
      localBundlePath: defaultLocalPath,
      installedAt: new Date().toISOString(),
    };
    const savedPath = await cacheStore.saveBundle(deps.appId, safeSlug, record, downloaded.data);
    const localBundlePath =
      typeof savedPath === "string" && savedPath.length > 0 ? savedPath : defaultLocalPath;
    savedPathByGame.set(safeSlug, {
      version: otaBundle.version,
      sha256: downloaded.sha256,
      path: localBundlePath,
    });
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
      bundlePath: localBundlePath,
      bundleBytes: new Uint8Array(downloaded.data),
      installedVersion: otaBundle.version,
      installed: true,
      fromCache: false,
      maintenance: false,
      forceStoreUpdate: false,
      storeUrl: "",
    };
  };

  const getInstalledGames = async (): Promise<readonly InstalledGameRecord[]> => {
    const records = await cacheStore.listRecords(deps.appId);
    if (typeof cacheStore.getBundleBytes !== "function") {
      return records;
    }
    const verified: InstalledGameRecord[] = [];
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const bytes = await cacheStore.getBundleBytes(deps.appId, rec.gameSlug);
      if (bytes && (rec.sizeBytes === 0 || bytes.byteLength > 0)) {
        verified.push(rec);
      }
    }
    return verified;
  };

  const clearGameCache = async (gameSlug: string): Promise<void> => {
    const safeSlug = validateGameSlug(gameSlug);
    revokeManualUrlsForGame(safeSlug);
    savedPathByGame.delete(safeSlug);
    await cacheStore.deleteGame(deps.appId, safeSlug);
  };

  const readCachedGameBundle = async (gameSlug: string): Promise<Uint8Array | null> => {
    const safeSlug = validateGameSlug(gameSlug);
    if (typeof cacheStore.getBundleBytes !== "function") {
      return null;
    }
    const bytes = await cacheStore.getBundleBytes(deps.appId, safeSlug);
    return bytes ? new Uint8Array(bytes) : null;
  };

  const createBundleBlobUrl = async (gameSlug: string): Promise<string | null> => {
    const safeSlug = validateGameSlug(gameSlug);
    const bytes = await readCachedGameBundle(safeSlug);
    if (!bytes) {
      return null;
    }
    if (
      typeof Blob === "undefined" ||
      typeof URL === "undefined" ||
      typeof URL.createObjectURL !== "function"
    ) {
      return null;
    }
    const ab = new ArrayBuffer(bytes.byteLength);
    new Uint8Array(ab).set(bytes);
    const blobUrl = URL.createObjectURL(new Blob([ab], { type: "application/zip" }));
    let set = manualBlobUrlsByGame.get(safeSlug);
    if (!set) {
      set = new Set<string>();
      manualBlobUrlsByGame.set(safeSlug, set);
    }
    set.add(blobUrl);
    return blobUrl;
  };

  const revokeBundleBlobUrl = (blobUrl: string): void => {
    if (!blobUrl) return;
    manualBlobUrlsByGame.forEach((set, slug) => {
      if (set.delete(blobUrl) && set.size === 0) {
        manualBlobUrlsByGame.delete(slug);
      }
    });
    revokeObjectUrlSafe(blobUrl);
  };

  return {
    getCatalog,
    getLaunchSpec,
    prepareGame,
    getInstalledGames,
    clearGameCache,
    readCachedGameBundle,
    createBundleBlobUrl,
    revokeBundleBlobUrl,
  };
}
