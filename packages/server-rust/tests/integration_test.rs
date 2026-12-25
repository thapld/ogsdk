use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use ogs_server_sdk::transport::{
    HttpRequest, HttpResponse, HttpTransport, HyperHttpTransport, TransportError,
};
use ogs_server_sdk::{
    DEFAULT_ISSUER, JwksError, JwksVerifier, JwksVerifierConfig, ManagedWalletClient,
    ManagedWalletConfig, SessionRevokedEvent, WalletCreditRequest, WalletDebitRequest,
    WalletRefundRequest, WebhookError, WebhookVerifier, WebhookVerifierConfig,
    canonical_webhook_message, compute_webhook_hmac,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

fn sign_test_jwt(sk: &SigningKey, kid: &str, typ: &str, claims: serde_json::Value) -> String {
    let hdr = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&json!({"alg": "EdDSA", "typ": typ, "kid": kid})).unwrap());
    let pay = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let sig = sk.sign(format!("{hdr}.{pay}").as_bytes());
    format!("{hdr}.{pay}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

struct MockJwksTransport {
    k1_x: String,
    k2_x: String,
    rotated: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HttpTransport for MockJwksTransport {
    async fn send(&self, _req: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let mut keys = vec![json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": self.k1_x
        })];
        if self.rotated.load(Ordering::SeqCst) {
            keys.push(json!({
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k2", "x": self.k2_x
            }));
        }
        Ok(HttpResponse {
            status: 200,
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"keys": keys})).unwrap(),
        })
    }
}

#[tokio::test]
async fn jwks_verifier_auto_refetch_and_sv_revocation() {
    let sk1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x22u8; 32]);
    let rotated = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let now_val = Arc::new(std::sync::atomic::AtomicI64::new(1766500000));
    let now_clone = now_val.clone();

    let transport = Arc::new(MockJwksTransport {
        k1_x: URL_SAFE_NO_PAD.encode(sk1.verifying_key().to_bytes()),
        k2_x: URL_SAFE_NO_PAD.encode(sk2.verifying_key().to_bytes()),
        rotated: rotated.clone(),
        hits: hits.clone(),
    });

    let verifier = JwksVerifier::new(JwksVerifierConfig {
        jwks_url: Some("https://ogs.example.test/.well-known/jwks.json".to_string()),
        expected_aud: Some("ogs-games".to_string()),
        expected_tenant: Some("tnt_demo".to_string()),
        refetch_cooldown_secs: 0,
        transport: Some(transport),
        now_secs: Some(Arc::new(move || now_clone.load(Ordering::SeqCst))),
        ..Default::default()
    })
    .unwrap();

    let tok1 = sign_test_jwt(
        &sk1,
        "k1",
        "at+jwt",
        json!({
            "iss": DEFAULT_ISSUER,
            "aud": ["ogs-games"],
            "sub": "ogs_rs_01",
            "tenant_id": "tnt_demo",
            "app_id": "demo",
            "role": "PLAYER",
            "sv": 1,
            "iat": 1766500000,
            "exp": 1766500900
        }),
    );
    let c1 = verifier
        .verify_access_token(&format!("Bearer {tok1}"))
        .await
        .unwrap();
    assert_eq!(c1.sub, "ogs_rs_01");
    assert_eq!(c1.sv, 1);

    // Key rotation triggers auto-refetch
    rotated.store(true, Ordering::SeqCst);
    now_val.fetch_add(2, Ordering::SeqCst);
    let tok2 = sign_test_jwt(
        &sk2,
        "k2",
        "at+jwt",
        json!({
            "iss": DEFAULT_ISSUER,
            "aud": ["ogs-games"],
            "sub": "ogs_rs_01",
            "tenant_id": "tnt_demo",
            "app_id": "demo",
            "role": "PLAYER",
            "sv": 2,
            "iat": 1766500002,
            "exp": 1766500902
        }),
    );
    let c2 = verifier.verify_access_token(&tok2).await.unwrap();
    assert_eq!(c2.sv, 2);
    assert!(hits.load(Ordering::SeqCst) >= 2);

    // Revoke below sv=2
    verifier.apply_session_revoked_event(&SessionRevokedEvent {
        event_id: "evt_rs_1".to_string(),
        event_type: "SESSION_REVOKED".to_string(),
        tenant_id: "tnt_demo".to_string(),
        app_id: "demo".to_string(),
        openid: "ogs_rs_01".to_string(),
        family_ids: vec![],
        session_version: 2,
        reason: "logout_all".to_string(),
        revoked_at: "2026-12-25T00:00:00Z".to_string(),
    });
    assert!(matches!(
        verifier.verify_access_token(&tok1).await,
        Err(JwksError::TokenRevoked)
    ));
    assert!(verifier.verify_access_token(&tok2).await.is_ok());
}

#[tokio::test]
async fn webhook_verifier_golden_canonical_and_skew() {
    let raw_body = br#"{"event_type":"FULFILLMENT_GRANTED","gross_fiat_dec":"100000.0000"}"#;
    let canonical =
        canonical_webhook_message("1766470000", "evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8", raw_body);
    assert_eq!(
        canonical,
        "1766470000.evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8.52ea697258f91693b9bd6a87315ecc0aaa4cd5c3544d8cb5c8955d5a4c4847dd"
    );
    assert_eq!(
        compute_webhook_hmac(b"ogs-golden-vector-hmac-secret-32b", &canonical),
        "sha256=779e747c65ba3874dd46c5c18bbc16be095c83380bf45f6e0c5d10eb8db74998"
    );

    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let mut keys = HashMap::new();
    keys.insert("k-wh-1".to_string(), sk.verifying_key());
    let verifier = WebhookVerifier::new(WebhookVerifierConfig {
        public_keys: keys,
        hmac_secret: Some(b"ogs-golden-vector-hmac-secret-32b".to_vec()),
        require_hmac: true,
        now_secs: Some(Arc::new(|| 1766470100)),
        ..Default::default()
    })
    .unwrap();

    let evt_body = br#"{"event_id":"evt_rs_sr_1","event_type":"SESSION_REVOKED","tenant_id":"tnt_demo","app_id":"demo","openid":"ogs_rs_01","session_version":5,"reason":"logout_all","revoked_at":"2026-12-25T00:00:00Z"}"#;
    let msg = canonical_webhook_message("1766470050", "evt_rs_sr_1", evt_body);
    let sig = sk.sign(msg.as_bytes());
    let hmac = compute_webhook_hmac(b"ogs-golden-vector-hmac-secret-32b", &msg);

    let mut hdrs = HashMap::new();
    hdrs.insert("X-OGS-Timestamp".to_string(), "1766470050".to_string());
    hdrs.insert("X-OGS-Event-Id".to_string(), "evt_rs_sr_1".to_string());
    hdrs.insert("X-OGS-Key-Id".to_string(), "k-wh-1".to_string());
    hdrs.insert(
        "X-OGS-Signature-Ed25519".to_string(),
        URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    );
    hdrs.insert("X-OGS-Signature".to_string(), hmac);

    let parsed = verifier
        .verify_session_revoked(&hdrs, evt_body)
        .await
        .unwrap();
    assert_eq!(parsed.session_version, 5);

    hdrs.insert("X-OGS-Timestamp".to_string(), "1766460000".to_string());
    assert!(matches!(
        verifier.verify_session_revoked(&hdrs, evt_body).await,
        Err(WebhookError::TimestampSkew)
    ));
}

struct MockWalletTransport {
    debit_attempts: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HttpTransport for MockWalletTransport {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        assert_eq!(
            req.headers.get("X-OGS-Service-Key").map(String::as_str),
            Some("svc_rs_key")
        );
        if req.url.contains("/wallet/balance") {
            return Ok(HttpResponse {
                status: 200,
                headers: HashMap::new(),
                body: serde_json::to_vec(&json!({
                    "tenant_id": "tnt_demo", "app_id": "demo", "openid": "ogs_1",
                    "account_id": "USER_MAIN:ogs_1", "currency": "COIN", "balance_dec": "500.00"
                }))
                .unwrap(),
            });
        }
        if req.url.ends_with("/wallet/debit") {
            let n = self.debit_attempts.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Ok(HttpResponse {
                    status: 503,
                    headers: HashMap::new(),
                    body: br#"{"code":"INTERNAL","detail":"transient"}"#.to_vec(),
                });
            }
            assert_eq!(
                req.headers.get("Idempotency-Key").map(String::as_str),
                Some("idem_rs_debit_1")
            );
            return Ok(HttpResponse {
                status: 200,
                headers: HashMap::new(),
                body: serde_json::to_vec(&json!({
                    "ledger_tx_id": "tx_rs_1", "idempotent_replay": false,
                    "tenant_id": "tnt_demo", "app_id": "demo", "openid": "ogs_1",
                    "currency": "COIN", "amount_dec": "100.00", "balance_dec": "400.00",
                    "committed_at": "2026-12-25T00:00:00Z"
                }))
                .unwrap(),
            });
        }
        Ok(HttpResponse {
            status: 200,
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({
                "ledger_tx_id": "tx_rs_2", "idempotent_replay": false,
                "tenant_id": "tnt_demo", "app_id": "demo", "openid": "ogs_1",
                "currency": "COIN", "amount_dec": "50.00", "balance_dec": "450.00",
                "committed_at": "2026-12-25T00:00:00Z"
            }))
            .unwrap(),
        })
    }
}

#[tokio::test]
async fn managed_wallet_client_retry_and_decimal_guard() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let client = ManagedWalletClient::new(ManagedWalletConfig {
        base_url: "https://ogs-internal.example.test".to_string(),
        service_key: "svc_rs_key".to_string(),
        max_retries: 2,
        retry_base_delay: Duration::from_millis(1),
        transport: Some(Arc::new(MockWalletTransport {
            debit_attempts: attempts.clone(),
        })),
    })
    .unwrap();

    let bal = client
        .get_balance("tnt_demo", "demo", "ogs_1", "COIN")
        .await
        .unwrap();
    assert_eq!(bal.balance_dec, "500.00");

    // Non-positive, leading-zero, and underscore decimals rejected (Sev-3 f parity with Go & TS)
    for bad_dec in ["0", "007.5", "1_000", "5.", ".5", "-1.00"] {
        let bad = client
            .debit(
                &WalletDebitRequest {
                    tenant_id: "tnt_demo".to_string(),
                    app_id: "demo".to_string(),
                    openid: "ogs_1".to_string(),
                    currency: "COIN".to_string(),
                    amount_dec: bad_dec.to_string(),
                    reason_code: "SPEND".to_string(),
                    reference_id: "ref_bad".to_string(),
                    memo: None,
                    metadata: None,
                },
                "idem_rs_bad_01",
            )
            .await;
        assert!(
            bad.is_err(),
            "expected invalid decimal '{bad_dec}' to be rejected"
        );
    }

    let deb = client
        .debit(
            &WalletDebitRequest {
                tenant_id: "tnt_demo".to_string(),
                app_id: "demo".to_string(),
                openid: "ogs_1".to_string(),
                currency: "COIN".to_string(),
                amount_dec: "100.00".to_string(),
                reason_code: "TABLE_BUYIN".to_string(),
                reference_id: "ref_1".to_string(),
                memo: None,
                metadata: None,
            },
            "idem_rs_debit_1",
        )
        .await
        .unwrap();
    assert_eq!(deb.balance_dec, "400.00");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);

    let cred = client
        .credit(
            &WalletCreditRequest {
                tenant_id: "tnt_demo".to_string(),
                app_id: "demo".to_string(),
                openid: "ogs_1".to_string(),
                currency: "COIN".to_string(),
                amount_dec: "50.00".to_string(),
                reason_code: "TABLE_CASHOUT".to_string(),
                reference_id: "ref_2".to_string(),
                memo: None,
                metadata: None,
            },
            "idem_rs_credit_1",
        )
        .await
        .unwrap();
    assert_eq!(cred.balance_dec, "450.00");

    let ref_res = client
        .refund(
            &WalletRefundRequest {
                tenant_id: "tnt_demo".to_string(),
                app_id: "demo".to_string(),
                openid: "ogs_1".to_string(),
                currency: "COIN".to_string(),
                original_reference_id: "ref_1".to_string(),
                reference_id: None,
                amount_dec: "50.00".to_string(),
                reason_code: "TABLE_CRASH_REFUND".to_string(),
                memo: None,
                metadata: None,
            },
            "idem_rs_refund_1",
        )
        .await
        .unwrap();
    assert_eq!(ref_res.balance_dec, "450.00");
}

struct CountingSlowJwksTransport {
    status: u16,
    body: Vec<u8>,
    hits: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HttpTransport for CountingSlowJwksTransport {
    async fn send(&self, _req: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok(HttpResponse {
            status: self.status,
            headers: HashMap::new(),
            body: self.body.clone(),
        })
    }
}

#[tokio::test]
async fn jwks_verifier_single_flight_and_outage_cooldown() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let jwks_body = serde_json::to_vec(&json!({
        "keys": [{
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
            "kid": "k_sf", "x": URL_SAFE_NO_PAD.encode(vk.as_bytes())
        }]
    }))
    .unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let verifier = Arc::new(
        JwksVerifier::new(JwksVerifierConfig {
            jwks_url: Some("https://ogs.example.test/.well-known/jwks.json".to_string()),
            expected_aud: Some("ogs-games".to_string()),
            expected_tenant: Some("tnt_demo".to_string()),
            refetch_cooldown_secs: 10,
            transport: Some(Arc::new(CountingSlowJwksTransport {
                status: 200,
                body: jwks_body,
                hits: hits.clone(),
            })),
            now_secs: Some(Arc::new(|| 1_766_500_000)),
            ..Default::default()
        })
        .unwrap(),
    );

    let tok = sign_test_jwt(
        &sk,
        "k_sf",
        "at+jwt",
        json!({
            "iss": DEFAULT_ISSUER, "aud": ["ogs-games"], "sub": "ogs_sf_rs",
            "tenant_id": "tnt_demo", "app_id": "demo", "role": "PLAYER", "sv": 1,
            "iat": 1_766_500_000, "exp": 1_766_500_900
        }),
    );

    // 20 concurrent cold verifies must trigger exactly 1 JWKS HTTP fetch
    let mut handles = Vec::new();
    for _ in 0..20 {
        let v = verifier.clone();
        let t = tok.clone();
        handles.push(tokio::spawn(async move { v.verify_access_token(&t).await }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_ok());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Outage cooldown: 20 concurrent + 1 sequential retry against HTTP 503 trigger only 1 fetch
    let outage_hits = Arc::new(AtomicUsize::new(0));
    let outage_verifier = Arc::new(
        JwksVerifier::new(JwksVerifierConfig {
            jwks_url: Some("https://ogs.example.test/.well-known/jwks.json".to_string()),
            expected_aud: Some("ogs-games".to_string()),
            expected_tenant: Some("tnt_demo".to_string()),
            refetch_cooldown_secs: 30,
            transport: Some(Arc::new(CountingSlowJwksTransport {
                status: 503,
                body: b"unavailable".to_vec(),
                hits: outage_hits.clone(),
            })),
            now_secs: Some(Arc::new(|| 1_766_500_000)),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut outage_handles = Vec::new();
    for _ in 0..20 {
        let v = outage_verifier.clone();
        let t = tok.clone();
        outage_handles.push(tokio::spawn(async move { v.verify_access_token(&t).await }));
    }
    for h in outage_handles {
        assert!(h.await.unwrap().is_err());
    }
    assert!(outage_verifier.verify_access_token(&tok).await.is_err());
    assert_eq!(outage_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn transport_accepts_https_urls_and_events_include_full_fields() {
    let _transport = HyperHttpTransport::new(Duration::from_secs(5));
    assert!(
        HyperHttpTransport::supports_uri("https://ogs.example.com/.well-known/jwks.json").is_ok()
    );
    assert!(HyperHttpTransport::supports_uri("http://127.0.0.1:8080/health/live").is_ok());
    assert!(HyperHttpTransport::supports_uri("ftp://bad.example.com/file").is_err());

    let fulfill: ogs_server_sdk::FulfillmentEvent = serde_json::from_str(
        r#"{"event_id":"e1","event_type":"SUBSCRIPTION_STARTED","tenant_id":"t","app_id":"a","openid":"ogs_1","legacy_uid":"uid_1","wallet_ownership_mode":"APP_OWNED_LEDGER","target_scope":{"tenant_id":"t","openid":"ogs_1","user_id":"u_1","server_id":"s1","role_id":"r1","content_ref":"vip:monthly"},"idempotency_key":"idem_12345678","source":"SUBSCRIPTION","provider":"apple","provider_ref":"pref_1","provider_payment_ref":"ppay_1","provider_account_id":"pacc_1","environment":"production","sku_id":"vip","store_product_id":"com.demo.vip","product_type":"SUBSCRIPTION","subscription":{"lifecycle_state":"activate","provider_subscription_id":"sub_1","original_transaction_id":"orig_tx_1","linked_purchase_token":"lpt_1","expires_at":"2027-01-25T00:00:00Z","has_authoritative_expiry":true,"auto_renew":true},"currency":"USD","currency_exponent":2,"gross_fiat_dec":"9.99","amount_minor_str":"999","external_order_id":"ord_1","order_no":"ORD-1","out_order_no":"OUT-1","extras_params":"k=v","grant_payload":{"currency_code":"VIP_DAYS","amount":"30"},"issued_at":"2026-12-25T00:00:00Z"}"#,
    )
    .unwrap();
    assert_eq!(fulfill.legacy_uid.as_deref(), Some("uid_1"));
    assert_eq!(fulfill.provider_ref.as_deref(), Some("pref_1"));
    assert_eq!(fulfill.provider_payment_ref.as_deref(), Some("ppay_1"));
    assert_eq!(fulfill.provider_account_id.as_deref(), Some("pacc_1"));
    assert_eq!(fulfill.store_product_id.as_deref(), Some("com.demo.vip"));
    assert_eq!(fulfill.currency_exponent, Some(2));
    assert_eq!(fulfill.amount_minor_str.as_deref(), Some("999"));
    assert_eq!(fulfill.order_no.as_deref(), Some("ORD-1"));
    assert_eq!(fulfill.out_order_no.as_deref(), Some("OUT-1"));
    assert_eq!(fulfill.extras_params.as_deref(), Some("k=v"));
    assert_eq!(
        fulfill
            .target_scope
            .as_ref()
            .and_then(|s| s.server_id.as_deref()),
        Some("s1")
    );
    let sub = fulfill.subscription.as_ref().unwrap();
    assert_eq!(sub.lifecycle_state, "activate");
    assert_eq!(sub.original_transaction_id.as_deref(), Some("orig_tx_1"));
    assert_eq!(sub.linked_purchase_token.as_deref(), Some("lpt_1"));
    assert_eq!(sub.expires_at.as_deref(), Some("2027-01-25T00:00:00Z"));
    assert!(sub.has_authoritative_expiry);
    assert!(sub.auto_renew);

    let refund: ogs_server_sdk::RefundNoticeEvent = serde_json::from_str(
        r#"{"event_id":"e2","event_type":"DISPUTE","notice_kind":"dispute","dispute_state":"created","tenant_id":"t","app_id":"a","openid":"ogs_1","idempotency_key":"idem_12345679","original_external_order_id":"ord_1","order_no":"ORD-1","provider":"stripe","provider_ref":"dp_1","currency":"USD","currency_exponent":2,"refund_amount_dec":"9.99","refund_amount_minor_str":"999","is_partial":false,"reason":"chargeback","issued_at":"2026-12-25T00:00:00Z"}"#,
    )
    .unwrap();
    assert_eq!(refund.dispute_state.as_deref(), Some("created"));
    assert_eq!(refund.order_no.as_deref(), Some("ORD-1"));
    assert_eq!(refund.provider_ref.as_deref(), Some("dp_1"));
    assert_eq!(refund.currency_exponent, Some(2));
    assert_eq!(refund.refund_amount_minor_str.as_deref(), Some("999"));
}

struct RotatingExclusiveJwksTransport {
    k1_x: String,
    k2_x: String,
    rotated_out: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl HttpTransport for RotatingExclusiveJwksTransport {
    async fn send(&self, _req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let keys = if !self.rotated_out.load(Ordering::SeqCst) {
            vec![json!({
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": self.k1_x
            })]
        } else {
            vec![json!({
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k2", "x": self.k2_x
            })]
        };
        Ok(HttpResponse {
            status: 200,
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"keys": keys})).unwrap(),
        })
    }
}

#[tokio::test]
async fn jwks_verifier_evicts_removed_keys_and_preserves_static_keys() {
    let sk1 = SigningKey::from_bytes(&[0x41u8; 32]);
    let sk2 = SigningKey::from_bytes(&[0x42u8; 32]);
    let sk_static = SigningKey::from_bytes(&[0x43u8; 32]);
    let rotated_out = Arc::new(AtomicBool::new(false));
    let now_val = Arc::new(std::sync::atomic::AtomicI64::new(1_766_500_000));
    let now_clone = now_val.clone();

    let mut static_keys = HashMap::new();
    static_keys.insert("k-static".to_string(), sk_static.verifying_key());

    let verifier = JwksVerifier::new(JwksVerifierConfig {
        jwks_url: Some("https://ogs.example.test/.well-known/jwks.json".to_string()),
        expected_aud: Some("ogs-games".to_string()),
        expected_tenant: Some("tnt_demo".to_string()),
        refetch_cooldown_secs: 0,
        static_keys,
        transport: Some(Arc::new(RotatingExclusiveJwksTransport {
            k1_x: URL_SAFE_NO_PAD.encode(sk1.verifying_key().to_bytes()),
            k2_x: URL_SAFE_NO_PAD.encode(sk2.verifying_key().to_bytes()),
            rotated_out: rotated_out.clone(),
        })),
        now_secs: Some(Arc::new(move || now_clone.load(Ordering::SeqCst))),
        ..Default::default()
    })
    .unwrap();

    let make_tok = |sk: &SigningKey, kid: &str| {
        sign_test_jwt(
            sk,
            kid,
            "at+jwt",
            json!({
                "iss": DEFAULT_ISSUER,
                "aud": ["ogs-games"],
                "sub": "ogs_evict_rs",
                "tenant_id": "tnt_demo",
                "app_id": "demo",
                "role": "PLAYER",
                "sv": 1,
                "iat": 1_766_500_000,
                "exp": 1_766_500_900
            }),
        )
    };

    let tok1 = make_tok(&sk1, "k1");
    let tok2 = make_tok(&sk2, "k2");
    let tok_static = make_tok(&sk_static, "k-static");

    assert!(verifier.verify_access_token(&tok1).await.is_ok());
    assert!(verifier.verify_access_token(&tok_static).await.is_ok());

    // Rotate JWKS to {k2} only (evicting k1) and refresh
    rotated_out.store(true, Ordering::SeqCst);
    now_val.fetch_add(2, Ordering::SeqCst);
    verifier.refresh_jwks().await.unwrap();

    // k1 MUST be rejected even with valid exp
    assert!(matches!(
        verifier.verify_access_token(&tok1).await,
        Err(JwksError::UnknownKid(_))
    ));
    // k2 and static key MUST succeed
    assert!(verifier.verify_access_token(&tok2).await.is_ok());
    assert!(verifier.verify_access_token(&tok_static).await.is_ok());
}

#[tokio::test]
async fn jwks_verifier_rejects_multibyte_utf8_tokens_without_panicking() {
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let mut static_keys = HashMap::new();
    static_keys.insert("k1".to_string(), sk.verifying_key());

    let verifier = JwksVerifier::new(JwksVerifierConfig {
        static_keys,
        ..Default::default()
    })
    .unwrap();

    for bad in ["🚀abc", "đăng nhập", "Bearer 🚀", "🚀🚀", "éééé"] {
        let res = verifier.verify_access_token(bad).await;
        assert!(
            matches!(res, Err(JwksError::InvalidToken(_))),
            "expected InvalidToken for {bad:?}, got {res:?}"
        );
    }
}

#[tokio::test]
async fn webhook_verifier_require_hmac_fail_closed_and_tenant_binding() {
    let sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let mut keys = HashMap::new();
    keys.insert("k1".to_string(), sk.verifying_key());

    // require_hmac=true without hmac_secret MUST fail closed
    assert!(matches!(
        WebhookVerifier::new(WebhookVerifierConfig {
            public_keys: keys.clone(),
            require_hmac: true,
            hmac_secret: None,
            ..Default::default()
        }),
        Err(WebhookError::Config(_))
    ));
    assert!(matches!(
        WebhookVerifier::new(WebhookVerifierConfig {
            public_keys: keys.clone(),
            require_hmac: true,
            hmac_secret: Some(Vec::new()),
            ..Default::default()
        }),
        Err(WebhookError::Config(_))
    ));
    // Whitespace-only expected_tenant_id / expected_app_id MUST fail closed as Config error
    assert!(matches!(
        WebhookVerifier::new(WebhookVerifierConfig {
            public_keys: keys.clone(),
            expected_tenant_id: Some("   ".to_string()),
            ..Default::default()
        }),
        Err(WebhookError::Config(_))
    ));
    assert!(matches!(
        WebhookVerifier::new(WebhookVerifierConfig {
            public_keys: keys.clone(),
            expected_app_id: Some("\t ".to_string()),
            ..Default::default()
        }),
        Err(WebhookError::Config(_))
    ));

    let verifier = WebhookVerifier::new(WebhookVerifierConfig {
        public_keys: keys,
        expected_tenant_id: Some("tnt_alpha".to_string()),
        expected_app_id: Some("app_alpha".to_string()),
        now_secs: Some(Arc::new(|| 1_766_470_100)),
        ..Default::default()
    })
    .unwrap();

    let sign_headers = |event_id: &str, body: &[u8]| {
        let ts = "1766470090";
        let msg = canonical_webhook_message(ts, event_id, body);
        let sig = sk.sign(msg.as_bytes());
        let mut h = HashMap::new();
        h.insert("X-OGS-Timestamp".to_string(), ts.to_string());
        h.insert("X-OGS-Event-Id".to_string(), event_id.to_string());
        h.insert("X-OGS-Key-Id".to_string(), "k1".to_string());
        h.insert(
            "X-OGS-Signature-Ed25519".to_string(),
            URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        );
        h
    };

    let ok_body = br#"{"event_id":"evt_rs_ok","event_type":"SESSION_REVOKED","tenant_id":"tnt_alpha","app_id":"app_alpha","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}"#;
    let parsed = verifier
        .verify_session_revoked(&sign_headers("evt_rs_ok", ok_body), ok_body)
        .await
        .unwrap();
    assert_eq!(parsed.tenant_id, "tnt_alpha");

    let cross_tenant_body = br#"{"event_id":"evt_rs_ot","event_type":"SESSION_REVOKED","tenant_id":"tnt_beta","app_id":"app_alpha","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}"#;
    assert!(matches!(
        verifier
            .verify_session_revoked(
                &sign_headers("evt_rs_ot", cross_tenant_body),
                cross_tenant_body
            )
            .await,
        Err(WebhookError::TenantMismatch)
    ));

    let cross_app_body = br#"{"event_id":"evt_rs_oa","event_type":"SESSION_REVOKED","tenant_id":"tnt_alpha","app_id":"app_beta","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}"#;
    assert!(matches!(
        verifier
            .verify_session_revoked(&sign_headers("evt_rs_oa", cross_app_body), cross_app_body)
            .await,
        Err(WebhookError::TenantMismatch)
    ));
}
