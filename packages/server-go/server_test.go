package ogsserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv ed25519.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": "EdDSA",
		"typ": typ,
		"kid": kid,
	})
	payBytes, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hdrBytes)
	p := base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(priv, []byte(h+"."+p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestJWKSVerifierAutoRefetchAndSessionVersionRevocation(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var rotated atomic.Bool
	var jwksHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwksHits.Add(1)
		keys := []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": "k1",
				"x":   base64.RawURLEncoding.EncodeToString(pub1),
			},
		}
		if rotated.Load() {
			keys = append(keys, map[string]string{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": "k2",
				"x":   base64.RawURLEncoding.EncodeToString(pub2),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()

	now := time.Unix(1766500000, 0).UTC()
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:         srv.URL + "/.well-known/jwks.json",
		ExpectedAud:     "ogs-games",
		ExpectedTenant:  "tnt_demo",
		RefetchCooldown: time.Millisecond,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok1 := signTestJWT(t, priv1, "k1", "at+jwt", map[string]any{
		"iss":       DefaultIssuer,
		"aud":       []string{"ogs-games"},
		"sub":       "ogs_player_1",
		"tenant_id": "tnt_demo",
		"app_id":    "demo_app",
		"role":      "PLAYER",
		"sv":        1,
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
	})

	claims, err := verifier.VerifyAccessToken(context.Background(), "Bearer "+tok1)
	if err != nil {
		t.Fatalf("expected valid token, got error: %v", err)
	}
	if claims.Subject != "ogs_player_1" || claims.SessionVersion != 1 {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong typ must fail closed
	wrongTyp := signTestJWT(t, priv1, "k1", "JWT", map[string]any{
		"iss":       DefaultIssuer,
		"aud":       []string{"ogs-games"},
		"sub":       "ogs_player_1",
		"tenant_id": "tnt_demo",
		"app_id":    "demo_app",
		"role":      "PLAYER",
		"sv":        1,
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
	})
	if _, err := verifier.VerifyAccessToken(context.Background(), wrongTyp); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for wrong typ, got %v", err)
	}

	// Simulate key rotation -> unknown kid k2 triggers auto-refetch
	rotated.Store(true)
	now = now.Add(time.Second)
	tok2 := signTestJWT(t, priv2, "k2", "at+jwt", map[string]any{
		"iss":       DefaultIssuer,
		"aud":       []string{"ogs-games"},
		"sub":       "ogs_player_1",
		"tenant_id": "tnt_demo",
		"app_id":    "demo_app",
		"role":      "PLAYER",
		"sv":        2,
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
	})
	claims2, err := verifier.VerifyAccessToken(context.Background(), tok2)
	if err != nil || claims2.SessionVersion != 2 {
		t.Fatalf("expected auto-refetch verify success, got claims=%+v err=%v", claims2, err)
	}
	if jwksHits.Load() < 2 {
		t.Fatalf("expected >= 2 JWKS fetches, got %d", jwksHits.Load())
	}

	// Apply session-revoked event with sv=2 -> tok1 (sv=1) rejected, tok2 (sv=2) still valid
	verifier.ApplySessionRevokedEvent(SessionRevokedEvent{
		TenantID:       "tnt_demo",
		OpenID:         "ogs_player_1",
		SessionVersion: 2,
	})
	if _, err := verifier.VerifyAccessToken(context.Background(), tok1); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked for sv=1, got %v", err)
	}
	if _, err := verifier.VerifyAccessToken(context.Background(), tok2); err != nil {
		t.Fatalf("expected sv=2 token still valid, got %v", err)
	}
}

func TestWebhookVerifierGoldenCanonicalAndSessionRevoked(t *testing.T) {
	// Verify byte-for-byte parity with contracts/test-vectors/s2s-signing-canonical.json
	rawBody := []byte(`{"event_type":"FULFILLMENT_GRANTED","gross_fiat_dec":"100000.0000"}`)
	canonical := CanonicalWebhookMessage("1766470000", "evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8", rawBody)
	wantCanonical := "1766470000.evt_01J9Z8X7W6V5U4T3S2R1Q0P9N8.52ea697258f91693b9bd6a87315ecc0aaa4cd5c3544d8cb5c8955d5a4c4847dd"
	if canonical != wantCanonical {
		t.Fatalf("canonical mismatch:\ngot:  %s\nwant: %s", canonical, wantCanonical)
	}
	hmacHdr := ComputeWebhookHMAC([]byte("ogs-golden-vector-hmac-secret-32b"), canonical)
	wantHMAC := "sha256=779e747c65ba3874dd46c5c18bbc16be095c83380bf45f6e0c5d10eb8db74998"
	if hmacHdr != wantHMAC {
		t.Fatalf("hmac mismatch:\ngot:  %s\nwant: %s", hmacHdr, wantHMAC)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1766470100, 0).UTC()
	verifier, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:  map[string]ed25519.PublicKey{"ogs-key-1": pub},
		HMACSecret:  []byte("ogs-golden-vector-hmac-secret-32b"),
		RequireHMAC: true,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	evtBody := []byte(`{"event_id":"evt_sr_001","event_type":"SESSION_REVOKED","tenant_id":"tnt_demo","app_id":"demo_app","openid":"ogs_p1","session_version":5,"reason":"logout_all","revoked_at":"2026-12-25T00:00:00Z"}`)
	msg := CanonicalWebhookMessage("1766470050", "evt_sr_001", evtBody)
	sig := ed25519.Sign(priv, []byte(msg))

	hdrs := http.Header{}
	hdrs.Set(HeaderTimestamp, "1766470050")
	hdrs.Set(HeaderEventID, "evt_sr_001")
	hdrs.Set(HeaderKeyID, "ogs-key-1")
	hdrs.Set(HeaderSignatureEd25519, base64.RawURLEncoding.EncodeToString(sig))
	hdrs.Set(HeaderSignatureHMAC, ComputeWebhookHMAC([]byte("ogs-golden-vector-hmac-secret-32b"), msg))

	evt, err := verifier.VerifySessionRevoked(context.Background(), hdrs, evtBody)
	if err != nil {
		t.Fatalf("expected valid webhook, got %v", err)
	}
	if evt.SessionVersion != 5 || evt.OpenID != "ogs_p1" {
		t.Fatalf("unexpected event: %+v", evt)
	}

	// Expired timestamp (> 300s skew) must fail closed
	hdrs.Set(HeaderTimestamp, "1766460000")
	if _, err := verifier.VerifySessionRevoked(context.Background(), hdrs, evtBody); !errors.Is(err, ErrWebhookTimestampSkew) {
		t.Fatalf("expected ErrWebhookTimestampSkew, got %v", err)
	}
}

func TestFulfillmentLiveOpsSourcesAndAppOwnedLedgerValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hmacSecret := []byte("liveops_hmac_secret_v2")
	now := time.Unix(1766500100, 0).UTC()
	verifier, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:       map[string]ed25519.PublicKey{"k_liveops": pub},
		HMACSecret:       hmacSecret,
		RequireHMAC:      true,
		ExpectedTenantID: "tnt_portal",
		ExpectedAppID:    "portal-global",
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	sign := func(eventID string, body []byte) http.Header {
		ts := "1766500090"
		canon := CanonicalWebhookMessage(ts, eventID, body)
		sig := ed25519.Sign(priv, []byte(canon))
		h := http.Header{}
		h.Set(HeaderTimestamp, ts)
		h.Set(HeaderEventID, eventID)
		h.Set(HeaderKeyID, "k_liveops")
		h.Set(HeaderSignatureEd25519, base64.RawURLEncoding.EncodeToString(sig))
		h.Set(HeaderSignatureHMAC, ComputeWebhookHMAC(hmacSecret, canon))
		return h
	}

	// Non-fiat LiveOps sources (LIVEOPS_CHECKIN, LIVEOPS_PROMO, MAIL_CLAIM) must validate cleanly without currency/gross_fiat_dec.
	for _, src := range []FulfillmentSource{
		FulfillmentSourceLiveOpsCheckin,
		FulfillmentSourceLiveOpsPromo,
		FulfillmentSourceMailClaim,
		FulfillmentSourceRewardedAd,
	} {
		eventID := "evt_" + strings.ToLower(string(src))
		body := []byte(fmt.Sprintf(`{
			"event_id":%q,"event_type":"FULFILLMENT_GRANTED","tenant_id":"tnt_portal","app_id":"portal-global",
			"openid":"ogs_p1","wallet_ownership_mode":"APP_OWNED_LEDGER",
			"target_scope":{"tenant_id":"tnt_portal","openid":"ogs_p1"},
			"idempotency_key":"idem_%s","source":%q,"provider":"ogs_liveops",
			"environment":"production","sku_id":"daily_day_1","product_type":"CONSUMABLE_CURRENCY",
			"grant_payload":{"currency_code":"GEM","amount":"50"},
			"external_order_id":"ord_%s","issued_at":"2026-12-25T00:00:00Z"
		}`, eventID, strings.ToLower(string(src)), string(src), strings.ToLower(string(src))))
		evt, vErr := verifier.VerifyFulfillment(context.Background(), sign(eventID, body), body)
		if vErr != nil {
			t.Fatalf("source %s should validate cleanly without fiat fields, got err: %v", src, vErr)
		}
		if evt.Source != string(src) || evt.WalletOwnershipMode != string(WalletOwnershipModeAppOwnedLedger) {
			t.Fatalf("unexpected verified event: %+v", evt)
		}
	}

	// Monetary IAP without currency / gross_fiat_dec must fail closed.
	iapNoFiat := []byte(`{
		"event_id":"evt_iap_bad","event_type":"FULFILLMENT_GRANTED","tenant_id":"tnt_portal","app_id":"portal-global",
		"openid":"ogs_p1","wallet_ownership_mode":"APP_OWNED_LEDGER",
		"idempotency_key":"idem_iap_bad","source":"IAP","provider":"apple",
		"environment":"production","sku_id":"gem_100","product_type":"CONSUMABLE_CURRENCY",
		"grant_payload":{"currency_code":"GEM","amount":"100"},"external_order_id":"ord_bad","issued_at":"2026-12-25T00:00:00Z"
	}`)
	if _, vErr := verifier.VerifyFulfillment(context.Background(), sign("evt_iap_bad", iapNoFiat), iapNoFiat); !errors.Is(vErr, ErrWebhookInvalidPayload) {
		t.Fatalf("expected ErrWebhookInvalidPayload for IAP missing currency/gross_fiat_dec, got %v", vErr)
	}

	// Unsupported wallet_ownership_mode (legacy removed mode) must fail closed.
	badMode := []byte(`{
		"event_id":"evt_bad_mode","event_type":"FULFILLMENT_GRANTED","tenant_id":"tnt_portal","app_id":"portal-global",
		"openid":"ogs_p1","wallet_ownership_mode":"LEGACY_MANAGED_MODE",
		"idempotency_key":"idem_bad_mode","source":"LIVEOPS_CHECKIN","provider":"ogs_liveops",
		"environment":"production","sku_id":"daily_1","product_type":"CONSUMABLE_CURRENCY",
		"grant_payload":{"currency_code":"GEM","amount":"10"},"external_order_id":"ord_bad_mode","issued_at":"2026-12-25T00:00:00Z"
	}`)
	if _, vErr := verifier.VerifyFulfillment(context.Background(), sign("evt_bad_mode", badMode), badMode); !errors.Is(vErr, ErrWebhookInvalidPayload) {
		t.Fatalf("expected ErrWebhookInvalidPayload for unsupported wallet_ownership_mode, got %v", vErr)
	}
}

func TestJWKSVerifierSingleFlightAndOutageCooldown(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"kid": "k_sf", "x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer srv.Close()

	now := time.Unix(1766500000, 0).UTC()
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:         srv.URL + "/.well-known/jwks.json",
		ExpectedAud:     "ogs-games",
		ExpectedTenant:  "tnt_demo",
		RefetchCooldown: 10 * time.Second,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := signTestJWT(t, priv, "k_sf", "at+jwt", map[string]any{
		"iss": DefaultIssuer, "aud": []string{"ogs-games"}, "sub": "ogs_sf_1",
		"tenant_id": "tnt_demo", "app_id": "demo", "role": "PLAYER", "sv": 1,
		"iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
	})

	// 20 concurrent cold verifies must coalesce into exactly 1 HTTP fetch.
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, verr := verifier.VerifyAccessToken(context.Background(), tok)
			errs <- verr
		}()
	}
	wg.Wait()
	close(errs)
	for verr := range errs {
		if verr != nil {
			t.Fatalf("unexpected concurrent verify error: %v", verr)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch for 20 concurrent cold verifies, got %d", hits.Load())
	}

	// Outage cooldown: 20 retries against a 500 JWKS endpoint within RefetchCooldown fire only 1 fetch.
	var outageHits atomic.Int32
	outageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outageHits.Add(1)
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer outageSrv.Close()

	outageVerifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:         outageSrv.URL + "/.well-known/jwks.json",
		ExpectedAud:     "ogs-games",
		ExpectedTenant:  "tnt_demo",
		RefetchCooldown: 30 * time.Second,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg2 sync.WaitGroup
	for range 20 {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, _ = outageVerifier.VerifyAccessToken(context.Background(), tok)
		}()
	}
	wg2.Wait()
	// Subsequent sequential call inside cooldown must also not refetch.
	_, _ = outageVerifier.VerifyAccessToken(context.Background(), tok)
	if outageHits.Load() != 1 {
		t.Fatalf("expected at most 1 JWKS fetch during outage cooldown, got %d", outageHits.Load())
	}

	// Verify Sev-2 #3 full s2s-fulfillment.yaml fields deserialize on FulfillmentEvent and RefundNoticeEvent
	var fulfill FulfillmentEvent
	fulfillJSON := `{
		"event_id":"e1","event_type":"SUBSCRIPTION_STARTED","tenant_id":"t","app_id":"a","openid":"ogs_1","legacy_uid":"uid_99",
		"wallet_ownership_mode":"APP_OWNED_LEDGER",
		"target_scope":{"tenant_id":"t","openid":"ogs_1","user_id":"u_1","server_id":"s1","role_id":"r1","content_ref":"vip:monthly"},
		"idempotency_key":"idem_12345678","source":"SUBSCRIPTION","provider":"apple",
		"provider_ref":"pref_1","provider_payment_ref":"ppay_1","provider_account_id":"pacc_1",
		"environment":"production","sku_id":"vip","store_product_id":"com.demo.vip","product_type":"SUBSCRIPTION",
		"grant_payload":{"currency_code":"VIP_DAYS","amount":"30"},
		"subscription":{"lifecycle_state":"activate","provider_subscription_id":"sub_1","original_transaction_id":"orig_tx_1","linked_purchase_token":"lpt_1","expires_at":"2027-01-25T00:00:00Z","has_authoritative_expiry":true,"auto_renew":true},
		"currency":"USD","currency_exponent":2,"gross_fiat_dec":"9.99","amount_minor_str":"999",
		"external_order_id":"ord_1","ad_event_id":"","order_no":"ORD-1","out_order_no":"OUT-1","extras_params":"k=v",
		"issued_at":"2026-12-25T00:00:00Z"
	}`
	if err := json.Unmarshal([]byte(fulfillJSON), &fulfill); err != nil {
		t.Fatal(err)
	}
	if fulfill.LegacyUID != "uid_99" || fulfill.ProviderRef != "pref_1" || fulfill.ProviderPaymentRef != "ppay_1" ||
		fulfill.ProviderAccountID != "pacc_1" || fulfill.StoreProductID != "com.demo.vip" ||
		fulfill.CurrencyExponent != 2 || fulfill.AmountMinorStr != "999" ||
		fulfill.OrderNo != "ORD-1" || fulfill.OutOrderNo != "OUT-1" || fulfill.ExtrasParams != "k=v" ||
		fulfill.TargetScope == nil || fulfill.TargetScope.ServerID != "s1" || fulfill.TargetScope.UserID != "u_1" ||
		fulfill.Subscription == nil || fulfill.Subscription.LifecycleState != "activate" ||
		fulfill.Subscription.OriginalTransactionID != "orig_tx_1" || fulfill.Subscription.LinkedPurchaseToken != "lpt_1" ||
		fulfill.Subscription.ExpiresAt != "2027-01-25T00:00:00Z" || !fulfill.Subscription.HasAuthoritativeExpiry || !fulfill.Subscription.AutoRenew {
		t.Fatalf("missing FulfillmentEvent fields: %+v", fulfill)
	}
	var refund RefundNoticeEvent
	refundJSON := `{
		"event_id":"e2","event_type":"DISPUTE","notice_kind":"dispute","dispute_state":"created",
		"tenant_id":"t","app_id":"a","openid":"ogs_1","idempotency_key":"idem_12345679",
		"original_external_order_id":"ord_1","order_no":"ORD-1","provider":"stripe","provider_ref":"dp_1",
		"currency":"USD","currency_exponent":2,"refund_amount_dec":"9.99","refund_amount_minor_str":"999",
		"is_partial":false,"reason":"chargeback","issued_at":"2026-12-25T00:00:00Z"
	}`
	if err := json.Unmarshal([]byte(refundJSON), &refund); err != nil {
		t.Fatal(err)
	}
	if refund.DisputeState != "created" || refund.OrderNo != "ORD-1" || refund.ProviderRef != "dp_1" ||
		refund.CurrencyExponent != 2 || refund.RefundAmountMinorStr != "999" {
		t.Fatalf("missing RefundNoticeEvent fields: %+v", refund)
	}
}

func TestJWKSVerifierDetachesSingleFlightFromCanceledFirstCaller(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(100 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"kid": "k_detach", "x": base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer srv.Close()

	now := time.Unix(1766500000, 0).UTC()
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:         srv.URL + "/.well-known/jwks.json",
		ExpectedAud:     "ogs-games",
		ExpectedTenant:  "tnt_demo",
		RefetchCooldown: 10 * time.Second,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := signTestJWT(t, priv, "k_detach", "at+jwt", map[string]any{
		"iss": DefaultIssuer, "aud": []string{"ogs-games"}, "sub": "ogs_detach_1",
		"tenant_id": "tnt_demo", "app_id": "demo", "role": "PLAYER", "sv": 1,
		"iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
	})

	// First caller enters with a short-lived 20ms ctx and cancels before the 100ms JWKS server responds.
	firstCtx, firstCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer firstCancel()
	firstDone := make(chan error, 1)
	go func() {
		_, verr := verifier.VerifyAccessToken(firstCtx, tok)
		firstDone <- verr
	}()

	// Give the first caller a moment to start the single-flight fetch, then launch 20 healthy callers.
	time.Sleep(5 * time.Millisecond)
	var wg sync.WaitGroup
	healthyErrs := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, verr := verifier.VerifyAccessToken(context.Background(), tok)
			healthyErrs <- verr
		}()
	}

	firstErr := <-firstDone
	if !errors.Is(firstErr, context.DeadlineExceeded) && !errors.Is(firstErr, context.Canceled) {
		t.Fatalf("expected first caller to return context error, got %v", firstErr)
	}
	wg.Wait()
	close(healthyErrs)
	for verr := range healthyErrs {
		if verr != nil {
			t.Fatalf("expected all 20 healthy callers to succeed despite first caller canceling, got %v", verr)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch, got %d", hits.Load())
	}
}

func TestJWKSVerifierEvictsRemovedKeysPreservingStaticKeys(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubStatic, privStatic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var rotatedOut atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var keys []map[string]string
		if !rotatedOut.Load() {
			keys = []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"kid": "k1", "x": base64.RawURLEncoding.EncodeToString(pub1),
			}}
		} else {
			keys = []map[string]string{{
				"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"kid": "k2", "x": base64.RawURLEncoding.EncodeToString(pub2),
			}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()

	now := time.Unix(1766500000, 0).UTC()
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:         srv.URL + "/.well-known/jwks.json",
		ExpectedAud:     "ogs-games",
		ExpectedTenant:  "tnt_demo",
		RefetchCooldown: time.Millisecond,
		StaticKeys:      map[string]ed25519.PublicKey{"k-static": pubStatic},
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	makeTok := func(priv ed25519.PrivateKey, kid string) string {
		return signTestJWT(t, priv, kid, "at+jwt", map[string]any{
			"iss": DefaultIssuer, "aud": []string{"ogs-games"}, "sub": "ogs_evict_1",
			"tenant_id": "tnt_demo", "app_id": "demo", "role": "PLAYER", "sv": 1,
			"iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
		})
	}
	tok1 := makeTok(priv1, "k1")
	tok2 := makeTok(priv2, "k2")
	tokStatic := makeTok(privStatic, "k-static")

	if _, err := verifier.VerifyAccessToken(context.Background(), tok1); err != nil {
		t.Fatalf("expected k1 token to verify before rotation, got %v", err)
	}
	if _, err := verifier.VerifyAccessToken(context.Background(), tokStatic); err != nil {
		t.Fatalf("expected static key token to verify, got %v", err)
	}

	// Rotate JWKS to {k2} only (evicting k1) and refresh
	rotatedOut.Store(true)
	now = now.Add(time.Second)
	if err := verifier.RefreshJWKS(context.Background()); err != nil {
		t.Fatalf("expected RefreshJWKS to succeed, got %v", err)
	}

	// k1 MUST be rejected even though exp is still valid
	if _, err := verifier.VerifyAccessToken(context.Background(), tok1); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("expected ErrUnknownKeyID for removed key k1, got %v", err)
	}
	// k2 MUST succeed
	if _, err := verifier.VerifyAccessToken(context.Background(), tok2); err != nil {
		t.Fatalf("expected k2 token to verify after rotation, got %v", err)
	}
	// explicit static key MUST still succeed
	if _, err := verifier.VerifyAccessToken(context.Background(), tokStatic); err != nil {
		t.Fatalf("expected static key token to survive rotation, got %v", err)
	}
}

func TestWebhookVerifierRequireHMACFailClosedAndTenantBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// RequireHMAC=true without secret MUST fail closed
	if _, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:  map[string]ed25519.PublicKey{"k1": pub},
		RequireHMAC: true,
	}); err == nil {
		t.Fatal("expected error when RequireHMAC is true and HMACSecret is empty")
	}

	// Whitespace-only ExpectedTenantID / ExpectedAppID MUST fail closed as config error
	if _, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:       map[string]ed25519.PublicKey{"k1": pub},
		ExpectedTenantID: "   ",
	}); err == nil {
		t.Fatal("expected error for whitespace-only ExpectedTenantID")
	}
	if _, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:    map[string]ed25519.PublicKey{"k1": pub},
		ExpectedAppID: "\t ",
	}); err == nil {
		t.Fatal("expected error for whitespace-only ExpectedAppID")
	}

	now := time.Unix(1766470100, 0).UTC()
	verifier, err := NewWebhookVerifier(WebhookVerifierConfig{
		PublicKeys:       map[string]ed25519.PublicKey{"k1": pub},
		ExpectedTenantID: "tnt_alpha",
		ExpectedAppID:    "app_alpha",
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	signHeaders := func(eventID string, body []byte) http.Header {
		ts := "1766470090"
		msg := CanonicalWebhookMessage(ts, eventID, body)
		sig := ed25519.Sign(priv, []byte(msg))
		h := http.Header{}
		h.Set(HeaderTimestamp, ts)
		h.Set(HeaderEventID, eventID)
		h.Set(HeaderKeyID, "k1")
		h.Set(HeaderSignatureEd25519, base64.RawURLEncoding.EncodeToString(sig))
		return h
	}

	// Validly signed event for tenant_alpha / app_alpha succeeds
	okBody := []byte(`{"event_id":"evt_ok","event_type":"SESSION_REVOKED","tenant_id":"tnt_alpha","app_id":"app_alpha","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}`)
	if _, err := verifier.VerifySessionRevoked(context.Background(), signHeaders("evt_ok", okBody), okBody); err != nil {
		t.Fatalf("expected matching tenant/app event to verify, got %v", err)
	}

	// Validly signed event for another tenant MUST be rejected
	otherTenantBody := []byte(`{"event_id":"evt_other_t","event_type":"SESSION_REVOKED","tenant_id":"tnt_beta","app_id":"app_alpha","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}`)
	if _, err := verifier.VerifySessionRevoked(context.Background(), signHeaders("evt_other_t", otherTenantBody), otherTenantBody); !errors.Is(err, ErrWebhookTenantMismatch) {
		t.Fatalf("expected ErrWebhookTenantMismatch for cross-tenant event, got %v", err)
	}

	// Validly signed event for another app MUST be rejected
	otherAppBody := []byte(`{"event_id":"evt_other_a","event_type":"SESSION_REVOKED","tenant_id":"tnt_alpha","app_id":"app_beta","openid":"ogs_1","session_version":2,"reason":"logout","revoked_at":"2026-12-25T00:00:00Z"}`)
	if _, err := verifier.VerifySessionRevoked(context.Background(), signHeaders("evt_other_a", otherAppBody), otherAppBody); !errors.Is(err, ErrWebhookTenantMismatch) {
		t.Fatalf("expected ErrWebhookTenantMismatch for cross-app event, got %v", err)
	}
}
