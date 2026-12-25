use crate::transport::{HttpRequest, HttpTransport, HyperHttpTransport};
use crate::webhook::SessionRevokedEvent;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_ISSUER: &str = "https://auth.ogs.internal";
pub const DEFAULT_JWT_LEEWAY_SECS: i64 = 30;
pub const DEFAULT_JWKS_CACHE_TTL_SECS: i64 = 300;
pub const DEFAULT_REFETCH_COOLDOWN_SECS: i64 = 5;

#[derive(Debug, Error)]
pub enum JwksError {
    #[error("invalid verifier configuration: {0}")]
    Config(String),
    #[error("invalid access token: {0}")]
    InvalidToken(String),
    #[error("access token expired")]
    TokenExpired,
    #[error("access token session version revoked")]
    TokenRevoked,
    #[error("unknown jwks kid: {0}")]
    UnknownKid(String),
    #[error("failed to fetch jwks: {0}")]
    FetchFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessClaims {
    pub iss: String,
    pub aud: Vec<String>,
    pub sub: String,
    pub tenant_id: String,
    pub app_id: String,
    pub role: String,
    pub sv: i64,
    pub is_guest: Option<bool>,
    pub legacy_uid: Option<String>,
    pub amr: Vec<String>,
    pub iat: i64,
    pub nbf: Option<i64>,
    pub exp: i64,
    pub jti: Option<String>,
}

pub struct JwksVerifierConfig {
    pub jwks_url: Option<String>,
    pub expected_issuer: String,
    pub expected_aud: Option<String>,
    pub expected_tenant: Option<String>,
    pub expected_app: Option<String>,
    pub leeway_secs: i64,
    pub cache_ttl_secs: i64,
    pub refetch_cooldown_secs: i64,
    pub static_keys: HashMap<String, VerifyingKey>,
    pub transport: Option<Arc<dyn HttpTransport>>,
    pub now_secs: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

impl Default for JwksVerifierConfig {
    fn default() -> Self {
        Self {
            jwks_url: None,
            expected_issuer: DEFAULT_ISSUER.to_string(),
            expected_aud: None,
            expected_tenant: None,
            expected_app: None,
            leeway_secs: DEFAULT_JWT_LEEWAY_SECS,
            cache_ttl_secs: DEFAULT_JWKS_CACHE_TTL_SECS,
            refetch_cooldown_secs: DEFAULT_REFETCH_COOLDOWN_SECS,
            static_keys: HashMap::new(),
            transport: None,
            now_secs: None,
        }
    }
}

#[derive(Deserialize)]
struct JwksDocument {
    keys: Vec<JwkItem>,
}

#[derive(Deserialize)]
struct JwkItem {
    kty: String,
    crv: String,
    alg: String,
    kid: String,
    x: String,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multi(Vec<String>),
}

#[derive(Deserialize)]
struct RawClaims {
    iss: String,
    aud: Option<AudClaim>,
    sub: String,
    tenant_id: String,
    app_id: String,
    role: String,
    sv: i64,
    is_guest: Option<bool>,
    legacy_uid: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default)]
    iat: i64,
    nbf: Option<i64>,
    #[serde(default)]
    exp: i64,
    jti: Option<String>,
}

struct VerifierState {
    fetched_keys: HashMap<String, VerifyingKey>,
    last_fetch_secs: Option<i64>,
    last_attempt_secs: Option<i64>,
    min_sv_by_account: HashMap<String, i64>,
}

pub struct JwksVerifier {
    jwks_url: Option<String>,
    expected_issuer: String,
    expected_aud: Option<String>,
    expected_tenant: Option<String>,
    expected_app: Option<String>,
    leeway_secs: i64,
    cache_ttl_secs: i64,
    refetch_cooldown_secs: i64,
    static_keys: HashMap<String, VerifyingKey>,
    transport: Arc<dyn HttpTransport>,
    now_secs: Arc<dyn Fn() -> i64 + Send + Sync>,
    state: RwLock<VerifierState>,
    refresh_gate: tokio::sync::Mutex<()>,
}

impl JwksVerifier {
    pub fn new(cfg: JwksVerifierConfig) -> Result<Self, JwksError> {
        let jwks_url = cfg
            .jwks_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if jwks_url.is_none() && cfg.static_keys.is_empty() {
            return Err(JwksError::Config(
                "either jwks_url or static_keys is required".to_string(),
            ));
        }
        let now_fn = cfg.now_secs.unwrap_or_else(|| {
            Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            })
        });
        let transport = cfg
            .transport
            .unwrap_or_else(|| Arc::new(HyperHttpTransport::default()));
        Ok(Self {
            jwks_url,
            expected_issuer: if cfg.expected_issuer.trim().is_empty() {
                DEFAULT_ISSUER.to_string()
            } else {
                cfg.expected_issuer.trim().to_string()
            },
            expected_aud: cfg
                .expected_aud
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            expected_tenant: cfg
                .expected_tenant
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            expected_app: cfg
                .expected_app
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            leeway_secs: cfg.leeway_secs.max(0),
            cache_ttl_secs: cfg.cache_ttl_secs.max(1),
            refetch_cooldown_secs: cfg.refetch_cooldown_secs.max(0),
            static_keys: cfg.static_keys,
            transport,
            now_secs: now_fn,
            state: RwLock::new(VerifierState {
                fetched_keys: HashMap::new(),
                last_fetch_secs: None,
                last_attempt_secs: None,
                min_sv_by_account: HashMap::new(),
            }),
            refresh_gate: tokio::sync::Mutex::new(()),
        })
    }

    pub fn revoke_below(&self, tenant_id: &str, openid: &str, min_session_version: i64) {
        if tenant_id.trim().is_empty() || openid.trim().is_empty() || min_session_version <= 0 {
            return;
        }
        let key = format!("{tenant_id}|{openid}");
        if let Ok(mut st) = self.state.write() {
            let entry = st.min_sv_by_account.entry(key).or_insert(0);
            if min_session_version > *entry {
                *entry = min_session_version;
            }
        }
    }

    pub fn apply_session_revoked_event(&self, evt: &SessionRevokedEvent) {
        self.revoke_below(&evt.tenant_id, &evt.openid, evt.session_version);
    }

    pub async fn refresh_jwks(&self) -> Result<(), JwksError> {
        let Some(url) = &self.jwks_url else {
            return Ok(());
        };
        let _guard = self.refresh_gate.lock().await;
        self.fetch_and_store_jwks(url).await
    }

    async fn fetch_and_store_jwks(&self, url: &str) -> Result<(), JwksError> {
        let mut headers = HashMap::new();
        headers.insert("Accept".to_string(), "application/json".to_string());
        let send_res = self
            .transport
            .send(HttpRequest {
                method: "GET".to_string(),
                url: url.to_string(),
                headers,
                body: None,
            })
            .await
            .map_err(|e| JwksError::FetchFailed(e.to_string()));

        let attempt_now = (self.now_secs)();
        let resp = match send_res {
            Ok(r) => r,
            Err(err) => {
                if let Ok(mut st) = self.state.write() {
                    st.last_attempt_secs = Some(attempt_now);
                }
                return Err(err);
            }
        };
        if resp.status != 200 {
            if let Ok(mut st) = self.state.write() {
                st.last_attempt_secs = Some(attempt_now);
            }
            return Err(JwksError::FetchFailed(format!("HTTP {}", resp.status)));
        }
        let doc: JwksDocument = match serde_json::from_slice(&resp.body) {
            Ok(d) => d,
            Err(e) => {
                if let Ok(mut st) = self.state.write() {
                    st.last_attempt_secs = Some(attempt_now);
                }
                return Err(JwksError::FetchFailed(format!("malformed jwks json: {e}")));
            }
        };

        let mut parsed = HashMap::new();
        for item in doc.keys {
            if item.kty != "OKP"
                || item.crv != "Ed25519"
                || item.alg != "EdDSA"
                || item.kid.trim().is_empty()
            {
                continue;
            }
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(item.x.trim()) else {
                continue;
            };
            let Ok(arr): Result<[u8; 32], _> = bytes.try_into() else {
                continue;
            };
            if let Ok(vk) = VerifyingKey::from_bytes(&arr) {
                parsed.insert(item.kid, vk);
            }
        }
        if parsed.is_empty() {
            if let Ok(mut st) = self.state.write() {
                st.last_attempt_secs = Some(attempt_now);
            }
            return Err(JwksError::FetchFailed(
                "jwks contained zero valid Ed25519 keys".to_string(),
            ));
        }
        let now = (self.now_secs)();
        if let Ok(mut st) = self.state.write() {
            // Atomically replace fetched keys so signing keys removed from JWKS are immediately evicted.
            st.fetched_keys = parsed;
            st.last_fetch_secs = Some(now);
            st.last_attempt_secs = Some(now);
        }
        Ok(())
    }

    pub async fn get_public_key(&self, kid: &str) -> Result<VerifyingKey, JwksError> {
        let clean_kid = kid.trim();
        if clean_kid.is_empty() {
            return Err(JwksError::UnknownKid(String::new()));
        }
        if let Some(vk) = self.static_keys.get(clean_kid) {
            return Ok(*vk);
        }
        let now = (self.now_secs)();
        let (cached, stale, can_attempt) = {
            let st = self
                .state
                .read()
                .map_err(|_| JwksError::InvalidToken("state lock poisoned".to_string()))?;
            let found = st.fetched_keys.get(clean_kid).copied();
            let is_stale = self.jwks_url.is_some()
                && st
                    .last_fetch_secs
                    .is_none_or(|t| now - t >= self.cache_ttl_secs);
            let attempt_ok = self.jwks_url.is_some()
                && st
                    .last_attempt_secs
                    .is_none_or(|t| now - t >= self.refetch_cooldown_secs);
            (found, is_stale, attempt_ok)
        };

        if let Some(vk) = cached
            && !stale
        {
            return Ok(vk);
        }
        let Some(url) = &self.jwks_url else {
            return Err(JwksError::UnknownKid(clean_kid.to_string()));
        };
        if !can_attempt {
            if let Some(vk) = cached {
                return Ok(vk);
            }
            return Err(JwksError::UnknownKid(clean_kid.to_string()));
        }

        // Single-flight gate: concurrent callers serialize and re-check cache/cooldown
        // so 20 concurrent cold lookups or outage retries trigger at most 1 HTTP fetch.
        let _guard = self.refresh_gate.lock().await;
        let now2 = (self.now_secs)();
        let (cached2, fresh2, within_cooldown2) = {
            let st = self
                .state
                .read()
                .map_err(|_| JwksError::InvalidToken("state lock poisoned".to_string()))?;
            let found = st.fetched_keys.get(clean_kid).copied();
            let fresh = st
                .last_fetch_secs
                .is_some_and(|t| now2 - t < self.cache_ttl_secs);
            let cooldown = st
                .last_attempt_secs
                .is_some_and(|t| now2 - t < self.refetch_cooldown_secs);
            (found, fresh, cooldown)
        };

        if let Some(vk) = cached2
            && fresh2
        {
            return Ok(vk);
        }
        if within_cooldown2 {
            if let Some(vk) = cached2 {
                return Ok(vk);
            }
            return Err(JwksError::UnknownKid(clean_kid.to_string()));
        }

        if let Err(e) = self.fetch_and_store_jwks(url).await {
            if let Some(vk) = cached2 {
                return Ok(vk);
            }
            return Err(e);
        }

        let st = self
            .state
            .read()
            .map_err(|_| JwksError::InvalidToken("state lock poisoned".to_string()))?;
        st.fetched_keys
            .get(clean_kid)
            .copied()
            .ok_or_else(|| JwksError::UnknownKid(clean_kid.to_string()))
    }

    pub async fn verify_access_token(&self, raw_token: &str) -> Result<AccessClaims, JwksError> {
        let mut token = raw_token.trim();
        if let Some(prefix) = token.get(..7)
            && prefix.eq_ignore_ascii_case("bearer ")
        {
            token = token.get(7..).unwrap_or_default().trim();
        }
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwksError::InvalidToken("malformed jwt".to_string()));
        };

        let hdr_bytes = URL_SAFE_NO_PAD
            .decode(hdr_b64)
            .map_err(|_| JwksError::InvalidToken("bad header base64url".to_string()))?;
        let hdr: JwtHeader = serde_json::from_slice(&hdr_bytes)
            .map_err(|_| JwksError::InvalidToken("bad header json".to_string()))?;
        if hdr.alg != "EdDSA" || hdr.typ != "at+jwt" || hdr.kid.trim().is_empty() {
            return Err(JwksError::InvalidToken(
                "header must specify alg=EdDSA, typ=at+jwt, and kid".to_string(),
            ));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| JwksError::InvalidToken("bad signature base64url".to_string()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| JwksError::InvalidToken("invalid ed25519 signature length".to_string()))?;
        let signature = Signature::from_bytes(&sig_arr);

        let vk = self.get_public_key(&hdr.kid).await?;
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        vk.verify(signing_input.as_bytes(), &signature)
            .map_err(|_| JwksError::InvalidToken("ed25519 verification failed".to_string()))?;

        let pay_bytes = URL_SAFE_NO_PAD
            .decode(pay_b64)
            .map_err(|_| JwksError::InvalidToken("bad payload base64url".to_string()))?;
        let raw: RawClaims = serde_json::from_slice(&pay_bytes)
            .map_err(|_| JwksError::InvalidToken("bad payload json".to_string()))?;

        let aud = match raw.aud {
            Some(AudClaim::Single(s)) if !s.is_empty() => vec![s],
            Some(AudClaim::Multi(v)) => v,
            _ => Vec::new(),
        };

        let now = (self.now_secs)();
        if raw.exp <= 0 || now > raw.exp + self.leeway_secs {
            return Err(JwksError::TokenExpired);
        }
        if let Some(nbf) = raw.nbf
            && now + self.leeway_secs < nbf
        {
            return Err(JwksError::InvalidToken("token not yet valid".to_string()));
        }
        if raw.iat > 0 && now + self.leeway_secs < raw.iat {
            return Err(JwksError::InvalidToken(
                "token issued in future".to_string(),
            ));
        }
        if raw.iss != self.expected_issuer {
            return Err(JwksError::InvalidToken("issuer mismatch".to_string()));
        }
        if let Some(exp_aud) = &self.expected_aud
            && !aud.iter().any(|a| a == exp_aud)
        {
            return Err(JwksError::InvalidToken("audience mismatch".to_string()));
        }
        if let Some(exp_tenant) = &self.expected_tenant
            && &raw.tenant_id != exp_tenant
        {
            return Err(JwksError::InvalidToken("tenant_id mismatch".to_string()));
        }
        if let Some(exp_app) = &self.expected_app
            && &raw.app_id != exp_app
        {
            return Err(JwksError::InvalidToken("app_id mismatch".to_string()));
        }
        if raw.sub.trim().is_empty() || raw.tenant_id.trim().is_empty() || raw.sv < 1 {
            return Err(JwksError::InvalidToken(
                "missing sub, tenant_id, or sv".to_string(),
            ));
        }

        let min_sv = self
            .state
            .read()
            .ok()
            .and_then(|st| {
                st.min_sv_by_account
                    .get(&format!("{}|{}", raw.tenant_id, raw.sub))
                    .copied()
            })
            .unwrap_or(0);
        if min_sv > 0 && raw.sv < min_sv {
            return Err(JwksError::TokenRevoked);
        }

        Ok(AccessClaims {
            iss: raw.iss,
            aud,
            sub: raw.sub,
            tenant_id: raw.tenant_id,
            app_id: raw.app_id,
            role: raw.role,
            sv: raw.sv,
            is_guest: raw.is_guest,
            legacy_uid: raw.legacy_uid,
            amr: raw.amr,
            iat: raw.iat,
            nbf: raw.nbf,
            exp: raw.exp,
            jti: raw.jti,
        })
    }
}
