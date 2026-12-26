use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

use crate::transport::{HttpRequest, HttpTransport, HyperHttpTransport, TransportError};

type HmacSha256 = Hmac<Sha256>;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Error)]
pub enum CdnAdminError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("cdn admin api HTTP {status} ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignedCdnUrlError {
    #[error("invalid signed cdn url")]
    InvalidUrl,
    #[error("missing exp or sig query parameter")]
    MissingParams,
    #[error("signed cdn url expired")]
    Expired,
    #[error("invalid signed cdn url signature")]
    InvalidSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignedCdnUrl {
    pub key_id: String,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdnStorageProfile {
    pub profile_id: String,
    pub tenant_id: String,
    pub app_id: String,
    pub provider: String,
    pub origin_endpoint: String,
    pub bucket: String,
    pub region: String,
    pub path_style: bool,
    pub cdn_base_url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub fallback_cdn_urls: Vec<String>,
    #[serde(default)]
    pub signing_key_id: String,
    pub purge_provider: String,
    #[serde(default)]
    pub purge_zone_or_url: String,
    pub is_default_write: bool,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCdnProfileRequest {
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    pub provider: String,
    pub origin_endpoint: String,
    pub bucket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_style: Option<bool>,
    pub cdn_base_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_cdn_urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_signing_secret: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_zone_or_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purge_api_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_purge_api_token: Option<bool>,
    pub is_default_write: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteCdnProfileRequest {
    pub tenant_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCdnProfileResult {
    pub profile_id: String,
    pub reachable: bool,
    pub status_code: u16,
    pub latency_ms: i64,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignUploadRequest {
    pub tenant_id: String,
    pub app_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_profile_id: Option<String>,
    pub asset_kind: String,
    pub visibility: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub mime_type: String,
    pub original_filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignUploadResult {
    pub asset_id: String,
    pub storage_profile_id: String,
    pub bucket: String,
    pub object_key: String,
    pub method: String,
    pub upload_url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub required_headers: HashMap<String, String>,
    #[serde(default)]
    pub cdn_url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub fallback_cdn_urls: Vec<String>,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitMultipartUploadResult {
    pub asset_id: String,
    pub storage_profile_id: String,
    pub bucket: String,
    pub object_key: String,
    pub multipart_upload_id: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignMultipartPartsRequest {
    pub tenant_id: String,
    pub part_numbers: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignedPart {
    pub part_number: u32,
    pub method: String,
    pub upload_url: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignMultipartPartsResult {
    pub asset_id: String,
    pub multipart_upload_id: String,
    pub parts: Vec<PresignedPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteMultipartUploadRequest {
    pub tenant_id: String,
    pub parts: Vec<CompletedPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdnAssetView {
    pub asset_id: String,
    pub tenant_id: String,
    pub app_id: String,
    pub storage_profile_id: String,
    pub bucket: String,
    pub object_key: String,
    pub asset_kind: String,
    pub visibility: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub mime_type: String,
    pub original_filename: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
    pub status: String,
    #[serde(default)]
    pub cdn_url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub fallback_cdn_urls: Vec<String>,
    pub cache_control: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListCdnAssetsFilter {
    pub tenant_id: Option<String>,
    pub app_id: Option<String>,
    pub asset_kind: Option<String>,
    pub visibility: Option<String>,
    pub storage_profile_id: Option<String>,
    pub prefix: Option<String>,
    pub status: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCdnAssetsResult {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub items: Vec<CdnAssetView>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteCdnAssetRequest {
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard_delete: Option<bool>,
    #[serde(default)]
    pub purge_cdn: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteCdnAssetResult {
    pub asset_id: String,
    pub status: String,
    pub object_deleted: bool,
    pub purge_triggered: bool,
    #[serde(default)]
    pub purge_status: Option<String>,
    #[serde(default)]
    pub purge_http_status: Option<u16>,
    #[serde(default)]
    pub purge_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcAbandonedUploadsResult {
    pub scanned: u64,
    pub aborted: u64,
    pub deleted: u64,
    pub failed: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub asset_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileListEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    items: Vec<CdnStorageProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

pub struct CdnAdminClient {
    base_url: String,
    default_headers: HashMap<String, String>,
    transport: Arc<dyn HttpTransport>,
}

impl CdnAdminClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self, CdnAdminError> {
        Self::with_transport(
            base_url,
            HashMap::new(),
            Arc::new(HyperHttpTransport::default()),
        )
    }

    pub fn with_transport(
        base_url: impl Into<String>,
        default_headers: HashMap<String, String>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self, CdnAdminError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(CdnAdminError::InvalidConfig(
                "base_url must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            base_url: trimmed,
            default_headers,
            transport,
        })
    }

    pub async fn list_profiles(
        &self,
        tenant_id: Option<&str>,
        app_id: Option<&str>,
    ) -> Result<Vec<CdnStorageProfile>, CdnAdminError> {
        let mut q = Vec::new();
        if let Some(t) = tenant_id.filter(|s| !s.is_empty()) {
            q.push(("tenant_id", t.to_string()));
        }
        if let Some(a) = app_id.filter(|s| !s.is_empty()) {
            q.push(("app_id", a.to_string()));
        }
        let env: ProfileListEnvelope = self
            .send_json("GET", "/profiles", &q, None::<&()>, None)
            .await?;
        Ok(env.items)
    }

    pub async fn upsert_profile(
        &self,
        profile_id: &str,
        req: &UpsertCdnProfileRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CdnStorageProfile, CdnAdminError> {
        self.send_json(
            "PUT",
            &format!("/profiles/{}", encode_segment(profile_id)),
            &[],
            Some(req),
            idempotency_key,
        )
        .await
    }

    pub async fn delete_profile(
        &self,
        profile_id: &str,
        req: &DeleteCdnProfileRequest,
        idempotency_key: Option<&str>,
    ) -> Result<(), CdnAdminError> {
        let _: serde_json::Value = self
            .send_json(
                "DELETE",
                &format!("/profiles/{}", encode_segment(profile_id)),
                &[],
                Some(req),
                idempotency_key,
            )
            .await?;
        Ok(())
    }

    pub async fn test_profile(
        &self,
        profile_id: &str,
        tenant_id: Option<&str>,
    ) -> Result<TestCdnProfileResult, CdnAdminError> {
        let body = tenant_id
            .filter(|s| !s.trim().is_empty())
            .map(|t| serde_json::json!({ "tenant_id": t.trim() }))
            .unwrap_or_else(|| serde_json::json!({}));
        self.send_json(
            "POST",
            &format!("/profiles/{}/test", encode_segment(profile_id)),
            &[],
            Some(&body),
            None,
        )
        .await
    }

    pub async fn presign_upload(
        &self,
        req: &PresignUploadRequest,
        idempotency_key: Option<&str>,
    ) -> Result<PresignUploadResult, CdnAdminError> {
        self.send_json(
            "POST",
            "/assets/presign-upload",
            &[],
            Some(req),
            idempotency_key,
        )
        .await
    }

    pub async fn complete_upload(
        &self,
        asset_id: &str,
        tenant_id: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<CdnAssetView, CdnAdminError> {
        let body = tenant_id
            .map(|t| serde_json::json!({ "tenant_id": t }))
            .unwrap_or_else(|| serde_json::json!({}));
        self.send_json(
            "POST",
            &format!("/assets/{}/complete", encode_segment(asset_id)),
            &[],
            Some(&body),
            idempotency_key,
        )
        .await
    }

    pub async fn init_multipart_upload(
        &self,
        req: &PresignUploadRequest,
        idempotency_key: Option<&str>,
    ) -> Result<InitMultipartUploadResult, CdnAdminError> {
        self.send_json(
            "POST",
            "/assets/multipart/init",
            &[],
            Some(req),
            idempotency_key,
        )
        .await
    }

    pub async fn presign_multipart_parts(
        &self,
        asset_id: &str,
        req: &PresignMultipartPartsRequest,
    ) -> Result<PresignMultipartPartsResult, CdnAdminError> {
        self.send_json(
            "POST",
            &format!("/assets/multipart/{}/parts", encode_segment(asset_id)),
            &[],
            Some(req),
            None,
        )
        .await
    }

    pub async fn complete_multipart_upload(
        &self,
        asset_id: &str,
        req: &CompleteMultipartUploadRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CdnAssetView, CdnAdminError> {
        self.send_json(
            "POST",
            &format!("/assets/multipart/{}/complete", encode_segment(asset_id)),
            &[],
            Some(req),
            idempotency_key,
        )
        .await
    }

    pub async fn abort_multipart_upload(
        &self,
        asset_id: &str,
        tenant_id: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<CdnAssetView, CdnAdminError> {
        let body = tenant_id
            .map(|t| serde_json::json!({ "tenant_id": t }))
            .unwrap_or_else(|| serde_json::json!({}));
        self.send_json(
            "POST",
            &format!("/assets/multipart/{}/abort", encode_segment(asset_id)),
            &[],
            Some(&body),
            idempotency_key,
        )
        .await
    }

    pub async fn list_assets(
        &self,
        filter: &ListCdnAssetsFilter,
    ) -> Result<ListCdnAssetsResult, CdnAdminError> {
        let mut q = Vec::new();
        if let Some(v) = &filter.tenant_id {
            q.push(("tenant_id", v.clone()));
        }
        if let Some(v) = &filter.app_id {
            q.push(("app_id", v.clone()));
        }
        if let Some(v) = &filter.asset_kind {
            q.push(("asset_kind", v.clone()));
        }
        if let Some(v) = &filter.visibility {
            q.push(("visibility", v.clone()));
        }
        if let Some(v) = &filter.storage_profile_id {
            q.push(("storage_profile_id", v.clone()));
        }
        if let Some(v) = &filter.prefix {
            q.push(("prefix", v.clone()));
        }
        if let Some(v) = &filter.status {
            q.push(("status", v.clone()));
        }
        if let Some(v) = &filter.cursor {
            q.push(("cursor", v.clone()));
        }
        if let Some(v) = filter.limit {
            q.push(("limit", v.to_string()));
        }
        self.send_json("GET", "/assets", &q, None::<&()>, None)
            .await
    }

    pub async fn get_asset(
        &self,
        asset_id: &str,
        tenant_id: Option<&str>,
    ) -> Result<CdnAssetView, CdnAdminError> {
        let mut q = Vec::new();
        if let Some(t) = tenant_id.filter(|s| !s.trim().is_empty()) {
            q.push(("tenant_id", t.trim().to_string()));
        }
        self.send_json(
            "GET",
            &format!("/assets/{}", encode_segment(asset_id)),
            &q,
            None::<&()>,
            None,
        )
        .await
    }

    pub async fn delete_asset(
        &self,
        asset_id: &str,
        req: &DeleteCdnAssetRequest,
        idempotency_key: Option<&str>,
    ) -> Result<DeleteCdnAssetResult, CdnAdminError> {
        self.send_json(
            "DELETE",
            &format!("/assets/{}", encode_segment(asset_id)),
            &[],
            Some(req),
            idempotency_key,
        )
        .await
    }

    pub async fn gc_abandoned_uploads(
        &self,
        tenant_id: Option<&str>,
        limit: Option<u32>,
    ) -> Result<GcAbandonedUploadsResult, CdnAdminError> {
        let mut map = serde_json::Map::new();
        if let Some(t) = tenant_id.filter(|s| !s.trim().is_empty()) {
            map.insert(
                "tenant_id".to_string(),
                serde_json::Value::String(t.trim().to_string()),
            );
        }
        if let Some(lim) = limit {
            map.insert("limit".to_string(), serde_json::Value::from(lim));
        }
        let body = serde_json::Value::Object(map);
        self.send_json("POST", "/assets/gc-abandoned", &[], Some(&body), None)
            .await
    }

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        sub_path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
        idempotency_key: Option<&str>,
    ) -> Result<R, CdnAdminError> {
        let mut url = format!("{}{}", self.base_url, sub_path);
        if !query.is_empty() {
            let encoded: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{}={}", encode_segment(k), encode_segment(v)))
                .collect();
            url.push('?');
            url.push_str(&encoded.join("&"));
        }

        let mut headers = self.default_headers.clone();
        headers.insert("Accept".to_string(), "application/json".to_string());
        let body_bytes = if let Some(b) = body {
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            Some(serde_json::to_vec(b)?)
        } else {
            None
        };
        if let Some(key) = idempotency_key.filter(|s| !s.trim().is_empty()) {
            headers.insert("Idempotency-Key".to_string(), key.trim().to_string());
        }

        let resp = self
            .transport
            .send(HttpRequest {
                method: method.to_string(),
                url,
                headers,
                body: body_bytes,
            })
            .await?;

        if resp.status < 200 || resp.status >= 300 {
            let parsed = serde_json::from_slice::<ApiErrorBody>(&resp.body).ok();
            return Err(CdnAdminError::Api {
                status: resp.status,
                code: parsed
                    .as_ref()
                    .filter(|p| !p.code.is_empty())
                    .map(|p| p.code.clone())
                    .unwrap_or_else(|| "HTTP_ERROR".to_string()),
                message: parsed
                    .as_ref()
                    .filter(|p| !p.message.is_empty())
                    .map(|p| p.message.clone())
                    .unwrap_or_else(|| String::from_utf8_lossy(&resp.body).to_string()),
            });
        }
        Ok(serde_json::from_slice(&resp.body)?)
    }
}

/// Verifies an Edge HMAC-SHA256 Signed CDN URL (`?exp=<unix>&kid=<kid>&sig=<base64url>`)
/// in constant time against canonical `tenant_id|app_id|object_key|exp`, checks that the
/// decoded URL path matches `object_key`, and percent-decodes `kid`.
pub fn verify_signed_cdn_url(
    signed_url: &str,
    tenant_id: &str,
    app_id: &str,
    object_key: &str,
    signing_secret: &str,
    now_unix_secs: i64,
) -> Result<VerifiedSignedCdnUrl, SignedCdnUrlError> {
    let secret = signing_secret.trim();
    if secret.is_empty() {
        return Err(SignedCdnUrlError::InvalidSignature);
    }
    let trimmed_url = signed_url.trim();
    let (before_query, query_raw) = trimmed_url
        .split_once('?')
        .ok_or(SignedCdnUrlError::InvalidUrl)?;
    let query_part = query_raw.split('#').next().unwrap_or(query_raw);

    let clean_key = object_key.trim().trim_start_matches('/');
    if clean_key.is_empty() {
        return Err(SignedCdnUrlError::InvalidSignature);
    }
    let after_scheme = before_query
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or(SignedCdnUrlError::InvalidUrl)?;
    let raw_path = after_scheme.split_once('/').map(|(_, p)| p).unwrap_or("");
    let decoded_path = percent_decode(raw_path, false).ok_or(SignedCdnUrlError::InvalidUrl)?;
    let clean_path = decoded_path.trim_start_matches('/');
    if clean_path != clean_key && !clean_path.ends_with(&format!("/{clean_key}")) {
        return Err(SignedCdnUrlError::InvalidSignature);
    }

    let mut exp_str = "";
    let mut kid_raw = "";
    let mut got_sig = "";
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "exp" => exp_str = v.trim(),
                "kid" => kid_raw = v.trim(),
                "sig" => got_sig = v.trim(),
                _ => {}
            }
        }
    }
    if exp_str.is_empty() || got_sig.is_empty() {
        return Err(SignedCdnUrlError::MissingParams);
    }
    let exp: i64 = exp_str
        .parse()
        .map_err(|_| SignedCdnUrlError::MissingParams)?;
    if exp <= 0 {
        return Err(SignedCdnUrlError::MissingParams);
    }
    if now_unix_secs > exp {
        return Err(SignedCdnUrlError::Expired);
    }

    let decoded_kid = percent_decode(kid_raw, true).ok_or(SignedCdnUrlError::InvalidUrl)?;
    let canonical = format!(
        "{}|{}|{}|{}",
        tenant_id.trim(),
        app_id.trim(),
        clean_key,
        exp
    );
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| SignedCdnUrlError::InvalidSignature)?;
    mac.update(canonical.as_bytes());
    let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    if !constant_time_eq_bytes(got_sig.as_bytes(), expected.as_bytes()) {
        return Err(SignedCdnUrlError::InvalidSignature);
    }
    Ok(VerifiedSignedCdnUrl {
        key_id: decoded_kid,
        expires_at_unix: exp,
    })
}

fn percent_decode(input: &str, plus_as_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}
