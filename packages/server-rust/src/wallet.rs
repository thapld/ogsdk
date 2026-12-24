use crate::transport::{HttpRequest, HttpTransport, HyperHttpTransport};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Clone, Error)]
#[error("ogs wallet error (http {status}, code={code}): {detail}")]
pub struct WalletApiError {
    pub status: u16,
    pub code: String,
    pub title: Option<String>,
    pub detail: String,
}

impl WalletApiError {
    pub fn is_retryable(&self) -> bool {
        self.status == 429 || (500..=599).contains(&self.status)
    }
}

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error(transparent)]
    Api(#[from] WalletApiError),
}

pub struct ManagedWalletConfig {
    pub base_url: String,
    pub service_key: String,
    pub max_retries: usize,
    pub retry_base_delay: Duration,
    pub transport: Option<Arc<dyn HttpTransport>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WalletBalanceResponse {
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub account_id: String,
    pub currency: String,
    pub balance_dec: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletDebitRequest {
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub currency: String,
    pub amount_dec: String,
    pub reason_code: String,
    pub reference_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletCreditRequest {
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub currency: String,
    pub amount_dec: String,
    pub reason_code: String,
    pub reference_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletRefundRequest {
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub currency: String,
    pub original_reference_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
    pub amount_dec: String,
    pub reason_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WalletMutationResponse {
    pub ledger_tx_id: String,
    pub idempotent_replay: bool,
    pub tenant_id: String,
    pub app_id: String,
    pub openid: String,
    pub currency: String,
    pub amount_dec: String,
    pub balance_dec: String,
    pub committed_at: String,
}

static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

pub struct ManagedWalletClient {
    base_url: String,
    service_key: String,
    max_retries: usize,
    retry_base_delay: Duration,
    transport: Arc<dyn HttpTransport>,
}

impl ManagedWalletClient {
    pub fn new(cfg: ManagedWalletConfig) -> Result<Self, WalletError> {
        let base = cfg.base_url.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            return Err(WalletError::Validation("base_url is required".to_string()));
        }
        let key = cfg.service_key.trim().to_string();
        if key.is_empty() {
            return Err(WalletError::Validation(
                "service_key is required".to_string(),
            ));
        }
        let transport = cfg
            .transport
            .unwrap_or_else(|| Arc::new(HyperHttpTransport::default()));
        Ok(Self {
            base_url: base,
            service_key: key,
            max_retries: cfg.max_retries.min(5),
            retry_base_delay: cfg.retry_base_delay,
            transport,
        })
    }

    pub async fn get_balance(
        &self,
        tenant_id: &str,
        app_id: &str,
        openid: &str,
        currency: &str,
    ) -> Result<WalletBalanceResponse, WalletError> {
        if tenant_id.is_empty()
            || app_id.is_empty()
            || openid.is_empty()
            || !is_valid_currency(currency)
        {
            return Err(WalletError::Validation(
                "invalid balance query parameters".to_string(),
            ));
        }
        let path = format!(
            "/internal/ogs/v1/wallet/balance?tenant_id={}&app_id={}&openid={}&currency={}",
            url_encode(tenant_id),
            url_encode(app_id),
            url_encode(openid),
            url_encode(currency),
        );
        self.request_json("GET", &path, None, None).await
    }

    pub async fn debit(
        &self,
        req: &WalletDebitRequest,
        idempotency_key: &str,
    ) -> Result<WalletMutationResponse, WalletError> {
        validate_mutation(
            &req.tenant_id,
            &req.app_id,
            &req.openid,
            &req.currency,
            &req.amount_dec,
            &req.reason_code,
            idempotency_key,
        )?;
        if req.reference_id.trim().is_empty() {
            return Err(WalletError::Validation(
                "reference_id is required for debit".to_string(),
            ));
        }
        let body = serde_json::to_vec(req).map_err(|e| WalletError::Validation(e.to_string()))?;
        self.request_json(
            "POST",
            "/internal/ogs/v1/wallet/debit",
            Some(body),
            Some(idempotency_key),
        )
        .await
    }

    pub async fn credit(
        &self,
        req: &WalletCreditRequest,
        idempotency_key: &str,
    ) -> Result<WalletMutationResponse, WalletError> {
        validate_mutation(
            &req.tenant_id,
            &req.app_id,
            &req.openid,
            &req.currency,
            &req.amount_dec,
            &req.reason_code,
            idempotency_key,
        )?;
        if req.reference_id.trim().is_empty() {
            return Err(WalletError::Validation(
                "reference_id is required for credit".to_string(),
            ));
        }
        let body = serde_json::to_vec(req).map_err(|e| WalletError::Validation(e.to_string()))?;
        self.request_json(
            "POST",
            "/internal/ogs/v1/wallet/credit",
            Some(body),
            Some(idempotency_key),
        )
        .await
    }

    pub async fn refund(
        &self,
        req: &WalletRefundRequest,
        idempotency_key: &str,
    ) -> Result<WalletMutationResponse, WalletError> {
        validate_mutation(
            &req.tenant_id,
            &req.app_id,
            &req.openid,
            &req.currency,
            &req.amount_dec,
            &req.reason_code,
            idempotency_key,
        )?;
        if req.original_reference_id.trim().is_empty() {
            return Err(WalletError::Validation(
                "original_reference_id is required for refund".to_string(),
            ));
        }
        let body = serde_json::to_vec(req).map_err(|e| WalletError::Validation(e.to_string()))?;
        self.request_json(
            "POST",
            "/internal/ogs/v1/wallet/refund",
            Some(body),
            Some(idempotency_key),
        )
        .await
    }

    async fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        idempotency_key: Option<&str>,
    ) -> Result<T, WalletError> {
        let req_id = format!(
            "req_rs_{:016x}",
            REQ_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let url = format!("{}{}", self.base_url, path_and_query);
        let max_attempts = self.max_retries + 1;

        for attempt in 0..max_attempts {
            let mut headers = HashMap::new();
            headers.insert("Accept".to_string(), "application/json".to_string());
            headers.insert("X-OGS-Service-Key".to_string(), self.service_key.clone());
            headers.insert("X-Request-Id".to_string(), req_id.clone());
            if body.is_some() {
                headers.insert("Content-Type".to_string(), "application/json".to_string());
            }
            if let Some(key) = idempotency_key {
                headers.insert("Idempotency-Key".to_string(), key.to_string());
            }

            let resp_res = self
                .transport
                .send(HttpRequest {
                    method: method.to_string(),
                    url: url.clone(),
                    headers,
                    body: body.clone(),
                })
                .await;

            match resp_res {
                Ok(resp) if (200..=299).contains(&resp.status) => {
                    return serde_json::from_slice(&resp.body)
                        .map_err(|e| WalletError::Validation(format!("decode json failed: {e}")));
                }
                Ok(resp) => {
                    let api_err = parse_wallet_error(resp.status, &resp.body);
                    if api_err.is_retryable() && attempt + 1 < max_attempts {
                        let delay = self.retry_base_delay * (1u32 << attempt);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(WalletError::Api(api_err));
                }
                Err(e) => {
                    if attempt + 1 < max_attempts {
                        let delay = self.retry_base_delay * (1u32 << attempt);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(WalletError::Transport(e.to_string()));
                }
            }
        }
        Err(WalletError::Transport("exhausted retries".to_string()))
    }
}

fn validate_mutation(
    tenant_id: &str,
    app_id: &str,
    openid: &str,
    currency: &str,
    amount_dec: &str,
    reason_code: &str,
    idempotency_key: &str,
) -> Result<(), WalletError> {
    if tenant_id.trim().is_empty() || app_id.trim().is_empty() || openid.trim().is_empty() {
        return Err(WalletError::Validation(
            "tenant_id, app_id, and openid are required".to_string(),
        ));
    }
    if !is_valid_currency(currency) {
        return Err(WalletError::Validation(format!(
            "invalid currency code '{currency}'"
        )));
    }
    validate_positive_decimal(amount_dec)?;
    if reason_code.trim().is_empty() {
        return Err(WalletError::Validation(
            "reason_code is required".to_string(),
        ));
    }
    if !(8..=128).contains(&idempotency_key.len()) {
        return Err(WalletError::Validation(
            "Idempotency-Key must be between 8 and 128 characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_positive_decimal(amount_dec: &str) -> Result<(), WalletError> {
    if !is_canonical_decimal_str(amount_dec) {
        return Err(WalletError::Validation(format!(
            "amount_dec '{amount_dec}' must match canonical decimal ^(0|[1-9][0-9]*)(\\.[0-9]{{1,8}})?$"
        )));
    }
    let parsed = Decimal::from_str(amount_dec)
        .map_err(|_| WalletError::Validation(format!("invalid decimal '{amount_dec}'")))?;
    if parsed <= Decimal::ZERO || parsed.scale() > 8 {
        return Err(WalletError::Validation(format!(
            "amount_dec '{amount_dec}' must be > 0 with scale <= 8"
        )));
    }
    Ok(())
}

/// Strictly enforces `^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$` (rejecting leading zeros like "007.5",
/// underscores like "1_000", signs, whitespace, and scientific notation).
fn is_canonical_decimal_str(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut parts = s.split('.');
    let int_part = match parts.next() {
        Some(p) if !p.is_empty() => p,
        _ => return false,
    };
    let frac_part = parts.next();
    if parts.next().is_some() {
        return false;
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return false;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(frac) = frac_part
        && (frac.is_empty() || frac.len() > 8 || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    true
}

fn is_valid_currency(currency: &str) -> bool {
    (2..=32).contains(&currency.len())
        && currency
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_wallet_error(status: u16, body: &[u8]) -> WalletApiError {
    #[derive(Deserialize)]
    struct ErrBody {
        code: Option<String>,
        title: Option<String>,
        detail: Option<String>,
        message: Option<String>,
    }
    if let Ok(parsed) = serde_json::from_slice::<ErrBody>(body) {
        WalletApiError {
            status,
            code: parsed.code.unwrap_or_else(|| format!("HTTP_{status}")),
            title: parsed.title,
            detail: parsed
                .detail
                .or(parsed.message)
                .unwrap_or_else(|| format!("HTTP {status}")),
        }
    } else {
        WalletApiError {
            status,
            code: format!("HTTP_{status}"),
            title: None,
            detail: String::from_utf8_lossy(body).into_owned(),
        }
    }
}
