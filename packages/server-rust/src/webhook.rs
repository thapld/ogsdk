use crate::jwks::JwksVerifier;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_WEBHOOK_MAX_SKEW_SECS: i64 = 300;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum WebhookError {
    #[error("invalid webhook verifier configuration: {0}")]
    Config(String),
    #[error("missing required webhook headers")]
    MissingHeaders,
    #[error("webhook timestamp outside allowed skew window")]
    TimestampSkew,
    #[error("invalid webhook signature")]
    InvalidSignature,
    #[error("invalid webhook json payload: {0}")]
    InvalidPayload(String),
}

#[async_trait]
pub trait PublicKeyLookup: Send + Sync {
    async fn lookup_key(&self, kid: &str) -> Option<VerifyingKey>;
}

#[async_trait]
impl PublicKeyLookup for JwksVerifier {
    async fn lookup_key(&self, kid: &str) -> Option<VerifyingKey> {
        self.get_public_key(kid).await.ok()
    }
}

pub struct WebhookVerifierConfig {
    pub public_keys: HashMap<String, VerifyingKey>,
    pub key_lookup: Option<Arc<dyn PublicKeyLookup>>,
    pub hmac_secret: Option<Vec<u8>>,
    pub require_hmac: bool,
    pub max_skew_secs: i64,
    pub now_secs: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

impl Default for WebhookVerifierConfig {
    fn default() -> Self {
        Self {
            public_keys: HashMap::new(),
            key_lookup: None,
            hmac_secret: None,
            require_hmac: false,
            max_skew_secs: DEFAULT_WEBHOOK_MAX_SKEW_SECS,
            now_secs: None,
        }
    }
}

pub fn canonical_webhook_message(timestamp: &str, event_id: &str, raw_body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_body);
    let body_hash = hex::encode(hasher.finalize());
    format!("{timestamp}.{event_id}.{body_hash}")
}

pub fn compute_webhook_hmac(secret: &[u8], canonical_message: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(canonical_message.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub struct WebhookVerifier {
    static_keys: HashMap<String, VerifyingKey>,
    key_lookup: Option<Arc<dyn PublicKeyLookup>>,
    hmac_secret: Option<Vec<u8>>,
    require_hmac: bool,
    max_skew_secs: i64,
    now_secs: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl WebhookVerifier {
    pub fn new(cfg: WebhookVerifierConfig) -> Result<Self, WebhookError> {
        if cfg.public_keys.is_empty() && cfg.key_lookup.is_none() {
            return Err(WebhookError::Config(
                "public_keys or key_lookup is required".to_string(),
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
        Ok(Self {
            static_keys: cfg.public_keys,
            key_lookup: cfg.key_lookup,
            hmac_secret: cfg.hmac_secret,
            require_hmac: cfg.require_hmac,
            max_skew_secs: cfg.max_skew_secs.max(1),
            now_secs: now_fn,
        })
    }

    pub async fn verify(
        &self,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
    ) -> Result<(), WebhookError> {
        let ts_raw = get_header(headers, "x-ogs-timestamp");
        let event_id = get_header(headers, "x-ogs-event-id");
        let key_id = get_header(headers, "x-ogs-key-id");
        let ed_sig = get_header(headers, "x-ogs-signature-ed25519");
        let hmac_hdr = get_header(headers, "x-ogs-signature");

        if ts_raw.is_empty() || event_id.is_empty() || key_id.is_empty() || ed_sig.is_empty() {
            return Err(WebhookError::MissingHeaders);
        }
        let mut ts_sec: i64 = ts_raw.parse().map_err(|_| WebhookError::TimestampSkew)?;
        if ts_sec <= 0 {
            return Err(WebhookError::TimestampSkew);
        }
        if ts_sec > 1_000_000_000_000 {
            ts_sec /= 1000;
        }
        let now = (self.now_secs)();
        if (now - ts_sec).abs() > self.max_skew_secs {
            return Err(WebhookError::TimestampSkew);
        }

        let canonical = canonical_webhook_message(ts_raw, event_id, raw_body);

        let vk = if let Some(k) = self.static_keys.get(key_id) {
            *k
        } else if let Some(lookup) = &self.key_lookup {
            lookup
                .lookup_key(key_id)
                .await
                .ok_or(WebhookError::InvalidSignature)?
        } else {
            return Err(WebhookError::InvalidSignature);
        };

        let sig_bytes = decode_sig(ed_sig).ok_or(WebhookError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(canonical.as_bytes(), &sig)
            .map_err(|_| WebhookError::InvalidSignature)?;

        if let Some(secret) = &self.hmac_secret
            && (self.require_hmac || !hmac_hdr.is_empty())
        {
            if hmac_hdr.is_empty() {
                return Err(WebhookError::InvalidSignature);
            }
            let expected_hex = hmac_hdr
                .strip_prefix("sha256=")
                .or_else(|| hmac_hdr.strip_prefix("SHA256="))
                .ok_or(WebhookError::InvalidSignature)?;
            let provided_mac =
                hex::decode(expected_hex).map_err(|_| WebhookError::InvalidSignature)?;
            let mut mac =
                HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any length");
            mac.update(canonical.as_bytes());
            mac.verify_slice(&provided_mac)
                .map_err(|_| WebhookError::InvalidSignature)?;
        }

        Ok(())
    }

    pub async fn verify_session_revoked(
        &self,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
    ) -> Result<SessionRevokedEvent, WebhookError> {
        self.verify(headers, raw_body).await?;
        serde_json::from_slice(raw_body).map_err(|e| WebhookError::InvalidPayload(e.to_string()))
    }

    pub async fn verify_fulfillment(
        &self,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
    ) -> Result<FulfillmentEvent, WebhookError> {
        self.verify(headers, raw_body).await?;
        serde_json::from_slice(raw_body).map_err(|e| WebhookError::InvalidPayload(e.to_string()))
    }

    pub async fn verify_refund_notice(
        &self,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
    ) -> Result<RefundNoticeEvent, WebhookError> {
        self.verify(headers, raw_body).await?;
        serde_json::from_slice(raw_body).map_err(|e| WebhookError::InvalidPayload(e.to_string()))
    }

    pub async fn verify_security_alert(
        &self,
        headers: &HashMap<String, String>,
        raw_body: &[u8],
    ) -> Result<SecurityAlertEvent, WebhookError> {
        self.verify(headers, raw_body).await?;
        serde_json::from_slice(raw_body).map_err(|e| WebhookError::InvalidPayload(e.to_string()))
    }
}

fn get_header<'a>(headers: &'a HashMap<String, String>, name_lower: &str) -> &'a str {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name_lower) {
            return v.trim();
        }
    }
    ""
}

fn decode_sig(raw: &str) -> Option<[u8; 64]> {
    let candidates = [
        URL_SAFE_NO_PAD.decode(raw),
        URL_SAFE.decode(raw),
        STANDARD.decode(raw),
    ];
    for c in candidates.into_iter().flatten() {
        if let Ok(arr) = c.try_into() {
            return Some(arr);
        }
    }
    None
}

#[derive(Debug, Clone, Deserialize)]
pub struct SessionRevokedEvent {
    pub event_id: String,
    pub event_type: String,
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    #[serde(default)]
    pub family_ids: Vec<String>,
    pub session_version: i64,
    pub reason: String,
    pub revoked_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecurityAlertEvent {
    pub event_id: String,
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub event_type: String,
    pub device_id: Option<String>,
    pub ip_hash: Option<String>,
    pub risk_score: Option<i32>,
    pub occurred_at: String,
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetScope {
    pub tenant_id: Option<String>,
    pub openid: Option<String>,
    pub user_id: Option<String>,
    pub server_id: Option<String>,
    pub role_id: Option<String>,
    pub content_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionLifecycle {
    pub lifecycle_state: String,
    pub provider_subscription_id: String,
    pub original_transaction_id: Option<String>,
    pub linked_purchase_token: Option<String>,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub has_authoritative_expiry: bool,
    #[serde(default)]
    pub auto_renew: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FulfillmentEvent {
    pub event_id: String,
    pub event_type: String,
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub legacy_uid: Option<String>,
    pub wallet_ownership_mode: String,
    pub target_scope: Option<TargetScope>,
    pub idempotency_key: String,
    pub source: String,
    pub provider: String,
    pub provider_ref: Option<String>,
    pub provider_payment_ref: Option<String>,
    pub provider_account_id: Option<String>,
    pub environment: String,
    pub sku_id: String,
    pub store_product_id: Option<String>,
    pub product_type: String,
    pub grant_payload: serde_json::Value,
    pub subscription: Option<SubscriptionLifecycle>,
    pub currency: Option<String>,
    pub currency_exponent: Option<u32>,
    pub gross_fiat_dec: Option<String>,
    pub amount_minor_str: Option<String>,
    pub external_order_id: String,
    pub ad_event_id: Option<String>,
    pub order_no: Option<String>,
    pub out_order_no: Option<String>,
    pub extras_params: Option<String>,
    pub issued_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RefundNoticeEvent {
    pub event_id: String,
    pub event_type: String,
    pub notice_kind: String,
    pub dispute_state: Option<String>,
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub idempotency_key: String,
    pub original_external_order_id: String,
    pub order_no: Option<String>,
    pub provider: String,
    pub provider_ref: Option<String>,
    pub currency: String,
    pub currency_exponent: Option<u32>,
    pub refund_amount_dec: String,
    pub refund_amount_minor_str: Option<String>,
    pub is_partial: bool,
    pub reason: String,
    pub issued_at: String,
}
