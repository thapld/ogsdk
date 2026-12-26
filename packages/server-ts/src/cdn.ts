import { createHmac, timingSafeEqual } from "node:crypto";

export type CdnStorageProvider =
  | "RUSTFS"
  | "S3_COMPATIBLE"
  | "CLOUDFLARE_R2"
  | "AWS_S3"
  | "GCS_S3";

export type CdnPurgeProvider = "NONE" | "CLOUDFLARE" | "WEBHOOK";
export type CdnProfileStatus = "ACTIVE" | "READ_ONLY" | "DISABLED";

export type CdnAssetKind =
  | "ART"
  | "COVER"
  | "FONT"
  | "AUDIO"
  | "I18N"
  | "SUBTITLE"
  | "OTA_BUNDLE"
  | "VIDEO_HLS"
  | "RAW_BINARY";

export type CdnVisibility = "PUBLIC_CACHEABLE" | "PRIVATE_PROTECTED";
export type CdnAssetStatus = "PENDING_UPLOAD" | "ACTIVE" | "DELETED";

export interface CdnStorageProfile {
  profile_id: string;
  tenant_id: string;
  app_id: string;
  provider: CdnStorageProvider;
  origin_endpoint: string;
  bucket: string;
  region: string;
  path_style: boolean;
  cdn_base_url: string;
  fallback_cdn_urls: string[];
  signing_key_id?: string;
  purge_provider: CdnPurgeProvider;
  purge_zone_or_url?: string;
  is_default_write: boolean;
  status: CdnProfileStatus;
  created_at: string;
  updated_at: string;
}

export interface UpsertCdnProfileInput {
  tenant_id: string;
  app_id?: string;
  provider: CdnStorageProvider;
  origin_endpoint: string;
  bucket: string;
  region?: string;
  path_style?: boolean;
  cdn_base_url: string;
  fallback_cdn_urls?: string[];
  access_key_id?: string;
  secret_access_key?: string;
  signing_secret?: string;
  clear_signing_secret?: boolean;
  signing_key_id?: string;
  purge_provider?: CdnPurgeProvider;
  purge_zone_or_url?: string;
  purge_api_token?: string;
  clear_purge_api_token?: boolean;
  is_default_write: boolean;
  status?: CdnProfileStatus;
  reason: string;
  automated?: boolean;
}

export interface DeleteCdnProfileInput {
  tenant_id: string;
  reason: string;
  automated?: boolean;
}

export interface TestCdnProfileResult {
  profile_id: string;
  reachable: boolean;
  status_code: number;
  latency_ms: number;
  message: string;
}

export interface PresignUploadInput {
  tenant_id: string;
  app_id: string;
  storage_profile_id?: string;
  asset_kind: CdnAssetKind;
  visibility: CdnVisibility;
  sha256: string;
  size_bytes: number;
  mime_type: string;
  original_filename: string;
  metadata?: Record<string, unknown>;
  ttl_seconds?: number;
}

export interface PresignUploadResult {
  asset_id: string;
  storage_profile_id: string;
  bucket: string;
  object_key: string;
  method: "PUT";
  upload_url: string;
  required_headers: Record<string, string>;
  cdn_url?: string;
  fallback_cdn_urls: string[];
  expires_at: string;
}

export interface InitMultipartUploadInput {
  tenant_id: string;
  app_id: string;
  storage_profile_id?: string;
  asset_kind: CdnAssetKind;
  visibility: CdnVisibility;
  sha256: string;
  size_bytes: number;
  mime_type: string;
  original_filename: string;
  metadata?: Record<string, unknown>;
}

export interface InitMultipartUploadResult {
  asset_id: string;
  storage_profile_id: string;
  bucket: string;
  object_key: string;
  multipart_upload_id: string;
  expires_at: string;
}

export interface PresignMultipartPartsInput {
  tenant_id: string;
  part_numbers: number[];
  ttl_seconds?: number;
}

export interface PresignedPart {
  part_number: number;
  method: "PUT";
  upload_url: string;
  expires_at: string;
}

export interface PresignMultipartPartsResult {
  asset_id: string;
  multipart_upload_id: string;
  parts: PresignedPart[];
}

export interface CompletedPartInput {
  part_number: number;
  etag: string;
}

export interface CompleteMultipartUploadInput {
  tenant_id: string;
  parts: CompletedPartInput[];
}

export interface CdnAssetView {
  asset_id: string;
  tenant_id: string;
  app_id: string;
  storage_profile_id: string;
  bucket: string;
  object_key: string;
  asset_kind: CdnAssetKind;
  visibility: CdnVisibility;
  sha256: string;
  size_bytes: number;
  mime_type: string;
  original_filename: string;
  metadata: Record<string, unknown>;
  status: CdnAssetStatus;
  cdn_url?: string;
  fallback_cdn_urls: string[];
  cache_control: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  expires_at?: string;
  deleted_at?: string;
}

export interface ListCdnAssetsFilter {
  tenant_id?: string;
  app_id?: string;
  asset_kind?: CdnAssetKind;
  visibility?: CdnVisibility;
  storage_profile_id?: string;
  prefix?: string;
  status?: CdnAssetStatus;
  cursor?: string;
  limit?: number;
}

export interface ListCdnAssetsResult {
  items: CdnAssetView[];
  next_cursor?: string;
}

export interface DeleteCdnAssetInput {
  tenant_id: string;
  hard_delete?: boolean;
  purge_cdn?: boolean;
  reason: string;
  automated?: boolean;
}

export interface DeleteCdnAssetResult {
  asset_id: string;
  status: string;
  object_deleted: boolean;
  purge_triggered: boolean;
  purge_status?: "SKIPPED" | "SUCCEEDED" | "FAILED";
  purge_http_status?: number;
  purge_error?: string;
}

export interface GcAbandonedUploadsResult {
  scanned: number;
  aborted: number;
  deleted: number;
  failed: number;
  asset_ids: string[];
}

export interface CdnAdminRequestContext {
  method: string;
  path: string;
  query: string;
  body: string;
  idempotencyKey?: string;
}

export interface CdnAdminRequestOptions {
  idempotencyKey?: string;
  headers?: Record<string, string>;
}

export interface CdnAdminClientConfig {
  /** Base URL of the OGS CDN administration API root (for example `https://admin.example.com/v1/cdn`). */
  baseUrl: string;
  /** Optional static headers attached to every request. */
  defaultHeaders?: Record<string, string>;
  /** Optional async request signer for custom gateway authentication, mTLS proxies, or step-up tokens. */
  signRequest?: (ctx: CdnAdminRequestContext) => Promise<Record<string, string>> | Record<string, string>;
  /** Optional custom fetch implementation (defaults to global `fetch`). */
  fetchImpl?: typeof fetch;
  /** Request timeout in milliseconds (default 15000). */
  timeoutMs?: number;
}

export class CdnAdminError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "CdnAdminError";
    this.status = status;
    this.code = code;
  }
}

export class CdnAdminClient {
  private readonly baseUrl: string;
  private readonly defaultHeaders: Record<string, string>;
  private readonly signRequest?: CdnAdminClientConfig["signRequest"];
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(config: CdnAdminClientConfig) {
    const trimmed = config.baseUrl.trim().replace(/\/+$/, "");
    if (!trimmed) {
      throw new Error("CdnAdminClient requires a non-empty baseUrl");
    }
    this.baseUrl = trimmed;
    this.defaultHeaders = { ...(config.defaultHeaders ?? {}) };
    this.signRequest = config.signRequest;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = config.timeoutMs ?? 15_000;
  }

  async listProfiles(filter?: { tenant_id?: string; app_id?: string }): Promise<CdnStorageProfile[]> {
    const qs = buildQuery({ tenant_id: filter?.tenant_id, app_id: filter?.app_id });
    const res = await this.request<{ items: CdnStorageProfile[] }>("GET", "/profiles", qs);
    return res.items ?? [];
  }

  async upsertProfile(
    profileId: string,
    input: UpsertCdnProfileInput,
    options?: CdnAdminRequestOptions,
  ): Promise<CdnStorageProfile> {
    return this.request<CdnStorageProfile>(
      "PUT",
      `/profiles/${encodeURIComponent(profileId)}`,
      "",
      input,
      options,
    );
  }

  async deleteProfile(
    profileId: string,
    input: DeleteCdnProfileInput,
    options?: CdnAdminRequestOptions,
  ): Promise<{ deleted: boolean; profile_id: string }> {
    return this.request<{ deleted: boolean; profile_id: string }>(
      "DELETE",
      `/profiles/${encodeURIComponent(profileId)}`,
      "",
      input,
      options,
    );
  }

  async testProfile(profileId: string, tenantId?: string): Promise<TestCdnProfileResult> {
    return this.request<TestCdnProfileResult>(
      "POST",
      `/profiles/${encodeURIComponent(profileId)}/test`,
      "",
      tenantId ? { tenant_id: tenantId } : {},
    );
  }

  async presignUpload(
    input: PresignUploadInput,
    options?: CdnAdminRequestOptions,
  ): Promise<PresignUploadResult> {
    return this.request<PresignUploadResult>("POST", "/assets/presign-upload", "", input, options);
  }

  async completeUpload(
    assetId: string,
    tenantId?: string,
    options?: CdnAdminRequestOptions,
  ): Promise<CdnAssetView> {
    return this.request<CdnAssetView>(
      "POST",
      `/assets/${encodeURIComponent(assetId)}/complete`,
      "",
      tenantId ? { tenant_id: tenantId } : {},
      options,
    );
  }

  async initMultipartUpload(
    input: InitMultipartUploadInput,
    options?: CdnAdminRequestOptions,
  ): Promise<InitMultipartUploadResult> {
    return this.request<InitMultipartUploadResult>("POST", "/assets/multipart/init", "", input, options);
  }

  async presignMultipartParts(
    assetId: string,
    input: PresignMultipartPartsInput,
    options?: CdnAdminRequestOptions,
  ): Promise<PresignMultipartPartsResult> {
    return this.request<PresignMultipartPartsResult>(
      "POST",
      `/assets/multipart/${encodeURIComponent(assetId)}/parts`,
      "",
      input,
      options,
    );
  }

  async completeMultipartUpload(
    assetId: string,
    input: CompleteMultipartUploadInput,
    options?: CdnAdminRequestOptions,
  ): Promise<CdnAssetView> {
    return this.request<CdnAssetView>(
      "POST",
      `/assets/multipart/${encodeURIComponent(assetId)}/complete`,
      "",
      input,
      options,
    );
  }

  async abortMultipartUpload(
    assetId: string,
    tenantId?: string,
    options?: CdnAdminRequestOptions,
  ): Promise<CdnAssetView> {
    return this.request<CdnAssetView>(
      "POST",
      `/assets/multipart/${encodeURIComponent(assetId)}/abort`,
      "",
      tenantId ? { tenant_id: tenantId } : {},
      options,
    );
  }

  async listAssets(filter?: ListCdnAssetsFilter): Promise<ListCdnAssetsResult> {
    const qs = buildQuery({
      tenant_id: filter?.tenant_id,
      app_id: filter?.app_id,
      asset_kind: filter?.asset_kind,
      visibility: filter?.visibility,
      storage_profile_id: filter?.storage_profile_id,
      prefix: filter?.prefix,
      status: filter?.status,
      cursor: filter?.cursor,
      limit: filter?.limit !== undefined ? String(filter.limit) : undefined,
    });
    return this.request<ListCdnAssetsResult>("GET", "/assets", qs);
  }

  async getAsset(assetId: string, tenantId?: string): Promise<CdnAssetView> {
    const qs = buildQuery({ tenant_id: tenantId });
    return this.request<CdnAssetView>("GET", `/assets/${encodeURIComponent(assetId)}`, qs);
  }

  async deleteAsset(
    assetId: string,
    input: DeleteCdnAssetInput,
    options?: CdnAdminRequestOptions,
  ): Promise<DeleteCdnAssetResult> {
    return this.request<DeleteCdnAssetResult>(
      "DELETE",
      `/assets/${encodeURIComponent(assetId)}`,
      "",
      input,
      options,
    );
  }

  async gcAbandonedUploads(input?: { tenant_id?: string; limit?: number }): Promise<GcAbandonedUploadsResult> {
    return this.request<GcAbandonedUploadsResult>("POST", "/assets/gc-abandoned", "", input ?? {});
  }

  private async request<T>(
    method: string,
    subPath: string,
    query: string,
    body?: unknown,
    options?: CdnAdminRequestOptions,
  ): Promise<T> {
    const url = `${this.baseUrl}${subPath}${query ? `?${query}` : ""}`;
    const bodyText = body !== undefined ? JSON.stringify(body) : "";
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...this.defaultHeaders,
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options?.idempotencyKey) {
      headers["Idempotency-Key"] = options.idempotencyKey;
    }
    if (this.signRequest) {
      const parsed = new URL(url);
      const signed = await this.signRequest({
        method,
        path: parsed.pathname,
        query: parsed.search.replace(/^\?/, ""),
        body: bodyText,
        idempotencyKey: options?.idempotencyKey,
      });
      Object.assign(headers, signed);
    }
    if (options?.headers) {
      Object.assign(headers, options.headers);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await this.fetchImpl(url, {
        method,
        headers,
        body: body !== undefined ? bodyText : undefined,
        signal: controller.signal,
      });
      const text = await resp.text();
      if (!resp.ok) {
        let code = "HTTP_ERROR";
        let msg = text || `HTTP ${resp.status}`;
        try {
          const parsedErr = JSON.parse(text) as { code?: string; message?: string };
          if (parsedErr.code) code = parsedErr.code;
          if (parsedErr.message) msg = parsedErr.message;
        } catch {
          // keep raw error message
        }
        throw new CdnAdminError(resp.status, code, msg);
      }
      return (text ? JSON.parse(text) : {}) as T;
    } finally {
      clearTimeout(timer);
    }
  }
}

export interface VerifySignedCdnUrlInput {
  signedUrl: string;
  tenantId: string;
  appId: string;
  objectKey: string;
  signingSecret: string;
  nowUnixSeconds?: number;
}

export interface VerifySignedCdnUrlResult {
  valid: boolean;
  reason?: "INVALID_URL" | "MISSING_PARAMS" | "EXPIRED" | "INVALID_SIGNATURE";
  keyId?: string;
  expiresAtUnix?: number;
}

/**
 * Verifies an Edge HMAC-SHA256 Signed CDN URL (`?exp=<unix>&kid=<kid>&sig=<base64url>`)
 * in constant time against canonical payload `tenant_id|app_id|object_key|exp`,
 * and checks that the decoded URL path matches `objectKey`.
 */
export function verifySignedCdnUrl(input: VerifySignedCdnUrlInput): VerifySignedCdnUrlResult {
  const secret = input.signingSecret.trim();
  if (!secret) {
    return { valid: false, reason: "INVALID_SIGNATURE" };
  }
  let parsed: URL;
  try {
    parsed = new URL(input.signedUrl);
  } catch {
    return { valid: false, reason: "INVALID_URL" };
  }
  const cleanKey = input.objectKey.trim().replace(/^\/+/, "");
  if (!cleanKey) {
    return { valid: false, reason: "INVALID_SIGNATURE" };
  }
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return { valid: false, reason: "INVALID_URL" };
  }
  const urlPath = decodedPath.replace(/^\/+/, "");
  if (urlPath !== cleanKey && !urlPath.endsWith(`/${cleanKey}`)) {
    return { valid: false, reason: "INVALID_SIGNATURE" };
  }
  const expStr = parsed.searchParams.get("exp")?.trim() ?? "";
  const kid = parsed.searchParams.get("kid")?.trim() ?? "";
  const gotSig = parsed.searchParams.get("sig")?.trim() ?? "";
  if (!expStr || !gotSig) {
    return { valid: false, reason: "MISSING_PARAMS" };
  }
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || exp <= 0 || String(exp) !== expStr) {
    return { valid: false, reason: "MISSING_PARAMS" };
  }
  const nowSec = input.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  if (nowSec > exp) {
    return { valid: false, reason: "EXPIRED", keyId: kid, expiresAtUnix: exp };
  }

  const canonical = `${input.tenantId.trim()}|${input.appId.trim()}|${cleanKey}|${exp}`;
  const expectedSig = createHmac("sha256", secret).update(canonical, "utf8").digest("base64url");
  const gotBuf = Buffer.from(gotSig, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (gotBuf.length !== expBuf.length || !timingSafeEqual(gotBuf, expBuf)) {
    return { valid: false, reason: "INVALID_SIGNATURE", keyId: kid, expiresAtUnix: exp };
  }
  return { valid: true, keyId: kid, expiresAtUnix: exp };
}

function buildQuery(params: Record<string, string | undefined>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") {
      sp.set(k, v);
    }
  }
  return sp.toString();
}
