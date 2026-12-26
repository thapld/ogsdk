import { sha256HexAsync } from "./ed25519.ts";
import { OgsError, OgsValidationError } from "./errors.ts";
import type { OgsHttpTransport } from "./http.ts";

export type CdnAssetKind =
  | "ART"
  | "COVER"
  | "FONT"
  | "AUDIO"
  | "I18N"
  | "SUBTITLE"
  | "OTA_BUNDLE"
  | "VIDEO_HLS"
  | "RAW_BINARY"
  | (string & {});

export type CdnVisibility = "PUBLIC_CACHEABLE" | "PRIVATE_PROTECTED" | (string & {});

export interface CdnAssetAccess {
  readonly asset_id: string;
  readonly asset_kind: CdnAssetKind;
  readonly visibility: CdnVisibility;
  readonly sha256: string;
  readonly size_bytes: number;
  readonly mime_type: string;
  readonly original_filename: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly cdn_url: string;
  readonly fallback_cdn_urls: readonly string[];
  readonly cache_control: string;
  readonly expires_at?: string;
}

export interface CdnAssetSummary {
  readonly asset_id: string;
  readonly asset_kind: CdnAssetKind;
  readonly visibility: CdnVisibility;
  readonly sha256: string;
  readonly size_bytes: number;
  readonly mime_type: string;
  readonly original_filename: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly cdn_url: string;
  readonly fallback_cdn_urls: readonly string[];
  readonly cache_control: string;
  readonly created_at: string;
}

export interface CdnAssetListFilter {
  readonly kind?: CdnAssetKind;
  readonly cursor?: string;
  readonly limit?: number;
}

export interface CdnAssetListResult {
  readonly items: readonly CdnAssetSummary[];
  readonly next_cursor?: string;
}

export interface CdnAssetResolveOptions {
  readonly ttlSeconds?: number;
}

export interface CdnAssetDownloadProgress {
  readonly loadedBytes: number;
  readonly totalBytes: number;
  readonly percent: number;
  readonly url: string;
}

export interface CdnAssetDownloadOptions {
  readonly ttlSeconds?: number;
  readonly timeoutMs?: number;
  readonly resumeBytes?: Uint8Array;
  readonly onProgress?: (progress: CdnAssetDownloadProgress) => void;
}

export interface CdnAssetDownloadResult {
  readonly assetId: string;
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
  readonly resolvedUrl: string;
  readonly attempts: number;
  readonly access: CdnAssetAccess;
}

export interface OgsAssetsNamespace {
  listAssets(filter?: CdnAssetListFilter): Promise<CdnAssetListResult>;
  resolveAsset(assetId: string, options?: CdnAssetResolveOptions): Promise<CdnAssetAccess>;
  downloadAsset(assetId: string, options?: CdnAssetDownloadOptions): Promise<CdnAssetDownloadResult>;
}

export interface AssetsNamespaceDeps {
  readonly transport: OgsHttpTransport;
  readonly fetchImpl: typeof fetch;
  readonly tenantId?: string;
  readonly defaultTimeoutMs?: number;
  readonly allowInsecureLocalhost?: boolean;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function isAllowedCdnDownloadUrl(rawUrl: string, allowInsecureLocalhost: boolean): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "https:") {
      return Boolean(parsed.hostname);
    }
    if (
      allowInsecureLocalhost &&
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function concatBytes(chunks: readonly Uint8Array[], totalLength: number): Uint8Array {
  const out = new Uint8Array(totalLength);
  let offset = 0;
  for (let i = 0; i < chunks.length; i += 1) {
    out.set(chunks[i], offset);
    offset += chunks[i].length;
  }
  return out;
}

async function fetchSingleCandidate(
  fetchImpl: typeof fetch,
  url: string,
  idleTimeoutMs: number,
  resumeBytes: Uint8Array | undefined,
  declaredSize: number,
  onProgress?: (progress: CdnAssetDownloadProgress) => void,
): Promise<
  | { ok: true; bytes: Uint8Array; usedResumePrefix: boolean }
  | { ok: false; retryable: boolean; status: number; message: string }
> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const resetIdleTimer = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => controller.abort(), idleTimeoutMs);
  };
  resetIdleTimer();
  try {
    const headers: Record<string, string> = {};
    const hasResume = resumeBytes !== undefined && resumeBytes.byteLength > 0;
    if (hasResume && resumeBytes) {
      headers.Range = `bytes=${resumeBytes.byteLength}-`;
    }
    const resp = await fetchImpl(url, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    resetIdleTimer();
    if (resp.status >= 500 || resp.status === 429) {
      return { ok: false, retryable: true, status: resp.status, message: `CDN returned HTTP ${resp.status}` };
    }
    if (!resp.ok && resp.status !== 206) {
      return { ok: false, retryable: false, status: resp.status, message: `CDN returned HTTP ${resp.status}` };
    }

    const usePrefix = hasResume && resp.status === 206 && resumeBytes !== undefined;
    const prefixLen = usePrefix && resumeBytes ? resumeBytes.byteLength : 0;
    const chunks: Uint8Array[] = usePrefix && resumeBytes ? [resumeBytes] : [];
    let loaded = prefixLen;

    const headerLenRaw = resp.headers.get("content-length");
    const headerLen = headerLenRaw ? Number.parseInt(headerLenRaw, 10) : 0;
    const totalBytes = declaredSize > 0 ? declaredSize : headerLen > 0 ? prefixLen + headerLen : 0;

    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      try {
        while (true) {
          resetIdleTimer();
          const step = await reader.read();
          if (step.done) {
            break;
          }
          resetIdleTimer();
          if (step.value && step.value.byteLength > 0) {
            chunks.push(step.value);
            loaded += step.value.byteLength;
            if (onProgress) {
              const pct = totalBytes > 0 ? Math.min(100, Math.round((loaded / totalBytes) * 100)) : 0;
              onProgress({ loadedBytes: loaded, totalBytes, percent: pct, url });
            }
          }
        }
      } catch (readErr) {
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        throw readErr;
      }
    } else {
      const ab = await resp.arrayBuffer();
      resetIdleTimer();
      const bodyBytes = new Uint8Array(ab);
      chunks.push(bodyBytes);
      loaded += bodyBytes.byteLength;
      if (onProgress) {
        const pct = totalBytes > 0 ? Math.min(100, Math.round((loaded / totalBytes) * 100)) : 100;
        onProgress({ loadedBytes: loaded, totalBytes, percent: pct, url });
      }
    }

    return { ok: true, bytes: concatBytes(chunks, loaded), usedResumePrefix: usePrefix };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, retryable: true, status: 0, message: msg };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export function createAssetsNamespace(deps: AssetsNamespaceDeps): OgsAssetsNamespace {
  const defaultTimeout = deps.defaultTimeoutMs ?? 15_000;
  const allowInsecure = Boolean(deps.allowInsecureLocalhost);

  const requireTenantHeaders = (): Record<string, string> => {
    const tenantId = (deps.tenantId ?? "").trim();
    if (!tenantId) {
      throw new OgsValidationError("tenantId must be configured in OgsInitConfig to use ogsdk.assets.");
    }
    return { "X-OGS-Tenant-Id": tenantId };
  };

  const listAssets = async (filter?: CdnAssetListFilter): Promise<CdnAssetListResult> => {
    const query: Record<string, string> = {};
    if (filter?.kind) {
      query.kind = filter.kind;
    }
    if (filter?.cursor) {
      query.cursor = filter.cursor;
    }
    if (filter?.limit !== undefined) {
      query.limit = String(filter.limit);
    }
    return deps.transport.requestJson<CdnAssetListResult>({
      method: "GET",
      path: "/v1/cdn/assets",
      query,
      includeAppKey: true,
      extraHeaders: requireTenantHeaders(),
    });
  };

  const resolveAsset = async (
    assetId: string,
    options?: CdnAssetResolveOptions,
  ): Promise<CdnAssetAccess> => {
    const cleanId = assetId.trim();
    if (!cleanId) {
      throw new OgsValidationError("assetId must be a non-empty string.");
    }
    const query: Record<string, string> = {};
    if (options?.ttlSeconds !== undefined) {
      query.ttl_seconds = String(options.ttlSeconds);
    }
    return deps.transport.requestJson<CdnAssetAccess>({
      method: "GET",
      path: `/v1/cdn/assets/${encodeURIComponent(cleanId)}/access`,
      query,
      includeAppKey: true,
      extraHeaders: requireTenantHeaders(),
    });
  };

  const downloadAsset = async (
    assetId: string,
    options?: CdnAssetDownloadOptions,
  ): Promise<CdnAssetDownloadResult> => {
    const access = await resolveAsset(assetId, { ttlSeconds: options?.ttlSeconds });
    const expectedSha = (access.sha256 ?? "").trim().toLowerCase();
    if (!SHA256_HEX_RE.test(expectedSha)) {
      throw new OgsError({
        code: "CDN_INVALID_MANIFEST",
        message: "Resolved CDN asset descriptor is missing a valid 64-hex sha256 digest.",
      });
    }

    const candidates: string[] = [];
    if (access.cdn_url) {
      candidates.push(access.cdn_url);
    }
    if (Array.isArray(access.fallback_cdn_urls)) {
      for (let i = 0; i < access.fallback_cdn_urls.length; i += 1) {
        const fb = access.fallback_cdn_urls[i];
        if (fb && candidates.indexOf(fb) === -1) {
          candidates.push(fb);
        }
      }
    }
    if (candidates.length === 0) {
      throw new OgsError({
        code: "CDN_NO_URLS",
        message: "Resolved CDN asset descriptor contains no download URLs.",
      });
    }

    const timeoutMs = options?.timeoutMs ?? defaultTimeout;
    let activeResume = options?.resumeBytes && options.resumeBytes.byteLength > 0 ? options.resumeBytes : undefined;
    let attempts = 0;
    let shaMismatchSeen = false;
    let lastStatus = 0;
    let lastMessage = "all CDN endpoints failed";

    for (let i = 0; i < candidates.length; i += 1) {
      const candidateUrl = candidates[i];
      if (!isAllowedCdnDownloadUrl(candidateUrl, allowInsecure)) {
        lastMessage = "CDN URL rejected by HTTPS safety policy";
        continue;
      }

      for (let pass = 0; pass < 2; pass += 1) {
        attempts += 1;
        const result = await fetchSingleCandidate(
          deps.fetchImpl,
          candidateUrl,
          timeoutMs,
          activeResume,
          access.size_bytes,
          options?.onProgress,
        );
        if (!result.ok) {
          if (result.status === 416 && activeResume !== undefined && pass === 0) {
            activeResume = undefined;
            continue;
          }
          lastStatus = result.status;
          lastMessage = result.message;
          break;
        }

        const actualSha = await sha256HexAsync(result.bytes);
        if (actualSha !== expectedSha) {
          if (result.usedResumePrefix && activeResume !== undefined && pass === 0) {
            activeResume = undefined;
            continue;
          }
          shaMismatchSeen = true;
          lastMessage = `SHA-256 mismatch from ${candidateUrl}: expected ${expectedSha}, got ${actualSha}`;
          break;
        }

        return {
          assetId: access.asset_id,
          sha256: expectedSha,
          sizeBytes: result.bytes.byteLength,
          mimeType: access.mime_type,
          bytes: result.bytes,
          resolvedUrl: candidateUrl,
          attempts,
          access,
        };
      }
    }

    if (shaMismatchSeen) {
      throw new OgsError({
        code: "CDN_SHA256_MISMATCH",
        message: lastMessage,
        httpStatus: 0,
      });
    }
    throw new OgsError({
      code: "CDN_DOWNLOAD_FAILED",
      message: lastMessage,
      httpStatus: lastStatus,
    });
  };

  return {
    listAssets,
    resolveAsset,
    downloadAsset,
  };
}
