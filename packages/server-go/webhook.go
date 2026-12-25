package ogsserver

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderSignatureEd25519 = "X-OGS-Signature-Ed25519"
	HeaderKeyID            = "X-OGS-Key-Id"
	HeaderSignatureHMAC    = "X-OGS-Signature"
	HeaderTimestamp        = "X-OGS-Timestamp"
	HeaderEventID          = "X-OGS-Event-Id"
	HeaderDeliveryAttempt  = "X-OGS-Delivery-Attempt"
	HeaderIdempotencyKey   = "Idempotency-Key"

	DefaultWebhookMaxSkew = 300 * time.Second
)

var (
	ErrWebhookInvalidSignature = errors.New("ogs: invalid webhook signature")
	ErrWebhookTimestampSkew    = errors.New("ogs: webhook timestamp outside allowed skew window")
	ErrWebhookMissingHeaders   = errors.New("ogs: missing required webhook headers")
	ErrWebhookTenantMismatch   = errors.New("ogs: webhook tenant_id or app_id mismatch")
	ErrWebhookInvalidPayload   = errors.New("ogs: invalid webhook payload")
)

var canonicalDecimalPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$`)

// WalletOwnershipMode enumerates supported wallet ownership modes in OGS v2.0.0+.
type WalletOwnershipMode string

const (
	WalletOwnershipModeAppOwnedLedger   WalletOwnershipMode = "APP_OWNED_LEDGER"
	WalletOwnershipModeExternalSeamless WalletOwnershipMode = "EXTERNAL_SEAMLESS"
)

// FulfillmentSource enumerates all valid S2S fulfillment sources in contracts/openapi/s2s-fulfillment.yaml.
type FulfillmentSource string

const (
	FulfillmentSourceIAP            FulfillmentSource = "IAP"
	FulfillmentSourceSubscription   FulfillmentSource = "SUBSCRIPTION"
	FulfillmentSourceWebTopup       FulfillmentSource = "WEB_TOPUP"
	FulfillmentSourceRewardedAd     FulfillmentSource = "REWARDED_AD"
	FulfillmentSourcePlatformCoin   FulfillmentSource = "PLATFORM_COIN"
	FulfillmentSourceLiveOpsCheckin FulfillmentSource = "LIVEOPS_CHECKIN"
	FulfillmentSourceLiveOpsPromo   FulfillmentSource = "LIVEOPS_PROMO"
	FulfillmentSourceMailClaim      FulfillmentSource = "MAIL_CLAIM"
)

// IsNonFiatFulfillmentSource reports whether a fulfillment source is exempt from fiat currency/gross_fiat_dec requirements.
func IsNonFiatFulfillmentSource(source FulfillmentSource) bool {
	switch source {
	case FulfillmentSourceRewardedAd,
		FulfillmentSourceLiveOpsCheckin,
		FulfillmentSourceLiveOpsPromo,
		FulfillmentSourceMailClaim:
		return true
	default:
		return false
	}
}

// ValidateFulfillmentEvent validates pure APP_OWNED_LEDGER / EXTERNAL_SEAMLESS mode,
// fulfillment source enum membership, and fiat vs non-fiat currency/gross_fiat_dec rules.
func ValidateFulfillmentEvent(evt FulfillmentEvent) error {
	switch WalletOwnershipMode(evt.WalletOwnershipMode) {
	case WalletOwnershipModeAppOwnedLedger, WalletOwnershipModeExternalSeamless:
	default:
		return fmt.Errorf("%w: unsupported wallet_ownership_mode %q", ErrWebhookInvalidPayload, evt.WalletOwnershipMode)
	}
	src := FulfillmentSource(evt.Source)
	switch src {
	case FulfillmentSourceIAP,
		FulfillmentSourceSubscription,
		FulfillmentSourceWebTopup,
		FulfillmentSourceRewardedAd,
		FulfillmentSourcePlatformCoin,
		FulfillmentSourceLiveOpsCheckin,
		FulfillmentSourceLiveOpsPromo,
		FulfillmentSourceMailClaim:
	default:
		return fmt.Errorf("%w: unsupported fulfillment source %q", ErrWebhookInvalidPayload, evt.Source)
	}
	if !IsNonFiatFulfillmentSource(src) {
		if strings.TrimSpace(evt.Currency) == "" {
			return fmt.Errorf("%w: currency is required for monetary fulfillment source %q", ErrWebhookInvalidPayload, evt.Source)
		}
		if !canonicalDecimalPattern.MatchString(strings.TrimSpace(evt.GrossFiatDec)) {
			return fmt.Errorf("%w: valid canonical gross_fiat_dec is required for monetary fulfillment source %q", ErrWebhookInvalidPayload, evt.Source)
		}
	} else if trimmed := strings.TrimSpace(evt.GrossFiatDec); trimmed != "" && !canonicalDecimalPattern.MatchString(trimmed) {
		return fmt.Errorf("%w: gross_fiat_dec must be a canonical decimal string", ErrWebhookInvalidPayload)
	}
	return nil
}

// PublicKeyResolver resolves an Ed25519 public key by key ID (implemented by *JWKSVerifier).
type PublicKeyResolver interface {
	GetPublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// WebhookVerifierConfig configures S2S Outbox webhook verification.
type WebhookVerifierConfig struct {
	PublicKeys       map[string]ed25519.PublicKey
	KeyResolver      PublicKeyResolver
	HMACSecret       []byte
	RequireHMAC      bool
	ExpectedTenantID string
	ExpectedAppID    string
	MaxSkew          time.Duration
	Now              func() time.Time
}

// WebhookVerifier verifies Ed25519 + optional HMAC-SHA256 signatures and timestamp skew
// on /internal/ogs/{fulfill,refund-notice,session-revoked,security-alert}.
type WebhookVerifier struct {
	staticKeys       map[string]ed25519.PublicKey
	keyResolver      PublicKeyResolver
	hmacSecret       []byte
	requireHMAC      bool
	expectedTenantID string
	expectedAppID    string
	maxSkew          time.Duration
	now              func() time.Time
}

// NewWebhookVerifier constructs an S2S Outbox webhook verifier.
func NewWebhookVerifier(cfg WebhookVerifierConfig) (*WebhookVerifier, error) {
	if len(cfg.PublicKeys) == 0 && cfg.KeyResolver == nil {
		return nil, errors.New("ogs: PublicKeys or KeyResolver is required for WebhookVerifier")
	}
	if cfg.RequireHMAC && len(cfg.HMACSecret) == 0 {
		return nil, errors.New("ogs: RequireHMAC is true but HMACSecret is empty")
	}
	expectedTenantID := strings.TrimSpace(cfg.ExpectedTenantID)
	if cfg.ExpectedTenantID != "" && expectedTenantID == "" {
		return nil, errors.New("ogs: ExpectedTenantID must not be whitespace-only")
	}
	expectedAppID := strings.TrimSpace(cfg.ExpectedAppID)
	if cfg.ExpectedAppID != "" && expectedAppID == "" {
		return nil, errors.New("ogs: ExpectedAppID must not be whitespace-only")
	}
	maxSkew := cfg.MaxSkew
	if maxSkew <= 0 {
		maxSkew = DefaultWebhookMaxSkew
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.PublicKeys))
	for kid, pub := range cfg.PublicKeys {
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ogs: invalid ed25519 public key for kid %q", kid)
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, pub)
		keys[kid] = cp
	}
	var secret []byte
	if len(cfg.HMACSecret) > 0 {
		secret = append([]byte(nil), cfg.HMACSecret...)
	}
	return &WebhookVerifier{
		staticKeys:       keys,
		keyResolver:      cfg.KeyResolver,
		hmacSecret:       secret,
		requireHMAC:      cfg.RequireHMAC,
		expectedTenantID: expectedTenantID,
		expectedAppID:    expectedAppID,
		maxSkew:          maxSkew,
		now:              nowFn,
	}, nil
}

// CanonicalWebhookMessage returns "<timestamp>.<event_id>.<sha256_lower_hex(rawBody)>".
func CanonicalWebhookMessage(timestamp, eventID string, rawBody []byte) string {
	sum := sha256.Sum256(rawBody)
	return timestamp + "." + eventID + "." + hex.EncodeToString(sum[:])
}

// ComputeWebhookHMAC returns "sha256=<hex>" over the canonical webhook message.
func ComputeWebhookHMAC(secret []byte, canonicalMessage string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonicalMessage))
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify verifies headers and raw body bytes for any OGS S2S outbox webhook.
func (w *WebhookVerifier) Verify(ctx context.Context, headers http.Header, rawBody []byte) error {
	tsRaw := strings.TrimSpace(headers.Get(HeaderTimestamp))
	eventID := strings.TrimSpace(headers.Get(HeaderEventID))
	keyID := strings.TrimSpace(headers.Get(HeaderKeyID))
	edSigRaw := strings.TrimSpace(headers.Get(HeaderSignatureEd25519))
	hmacHeader := strings.TrimSpace(headers.Get(HeaderSignatureHMAC))

	if tsRaw == "" || eventID == "" || keyID == "" || edSigRaw == "" {
		return ErrWebhookMissingHeaders
	}
	tsSec, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || tsSec <= 0 {
		return ErrWebhookTimestampSkew
	}
	// Support millisecond timestamps if 13 digits while normalizing to seconds.
	if tsSec > 1_000_000_000_000 {
		tsSec /= 1000
	}
	delta := w.now().Sub(time.Unix(tsSec, 0).UTC())
	if delta < -w.maxSkew || delta > w.maxSkew {
		return ErrWebhookTimestampSkew
	}

	canonical := CanonicalWebhookMessage(tsRaw, eventID, rawBody)

	pub, err := w.resolvePublicKey(ctx, keyID)
	if err != nil {
		return ErrWebhookInvalidSignature
	}
	sigBytes, err := decodeSig(edSigRaw)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrWebhookInvalidSignature
	}
	if !ed25519.Verify(pub, []byte(canonical), sigBytes) {
		return ErrWebhookInvalidSignature
	}

	if w.requireHMAC {
		if len(w.hmacSecret) == 0 || hmacHeader == "" {
			return ErrWebhookInvalidSignature
		}
		expected := ComputeWebhookHMAC(w.hmacSecret, canonical)
		if !hmac.Equal([]byte(strings.ToLower(hmacHeader)), []byte(expected)) {
			return ErrWebhookInvalidSignature
		}
	} else if len(w.hmacSecret) > 0 && hmacHeader != "" {
		expected := ComputeWebhookHMAC(w.hmacSecret, canonical)
		if !hmac.Equal([]byte(strings.ToLower(hmacHeader)), []byte(expected)) {
			return ErrWebhookInvalidSignature
		}
	}

	if w.expectedTenantID != "" || w.expectedAppID != "" {
		var scope struct {
			TenantID string `json:"tenant_id"`
			AppID    string `json:"app_id"`
		}
		if err := json.Unmarshal(rawBody, &scope); err != nil {
			return fmt.Errorf("ogs: invalid webhook json: %w", err)
		}
		if w.expectedTenantID != "" && subtle.ConstantTimeCompare([]byte(scope.TenantID), []byte(w.expectedTenantID)) != 1 {
			return ErrWebhookTenantMismatch
		}
		if w.expectedAppID != "" && subtle.ConstantTimeCompare([]byte(scope.AppID), []byte(w.expectedAppID)) != 1 {
			return ErrWebhookTenantMismatch
		}
	}
	return nil
}

func (w *WebhookVerifier) resolvePublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	if pub, ok := w.staticKeys[kid]; ok {
		return pub, nil
	}
	if w.keyResolver != nil {
		return w.keyResolver.GetPublicKey(ctx, kid)
	}
	return nil, ErrUnknownKeyID
}

func decodeSig(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// VerifySessionRevoked verifies and parses POST /internal/ogs/session-revoked.
func (w *WebhookVerifier) VerifySessionRevoked(ctx context.Context, headers http.Header, rawBody []byte) (SessionRevokedEvent, error) {
	if err := w.Verify(ctx, headers, rawBody); err != nil {
		return SessionRevokedEvent{}, err
	}
	var evt SessionRevokedEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		return SessionRevokedEvent{}, fmt.Errorf("ogs: invalid session-revoked json: %w", err)
	}
	return evt, nil
}

// VerifyFulfillment verifies and parses POST /internal/ogs/fulfill.
func (w *WebhookVerifier) VerifyFulfillment(ctx context.Context, headers http.Header, rawBody []byte) (FulfillmentEvent, error) {
	if err := w.Verify(ctx, headers, rawBody); err != nil {
		return FulfillmentEvent{}, err
	}
	var evt FulfillmentEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		return FulfillmentEvent{}, fmt.Errorf("ogs: invalid fulfillment json: %w", err)
	}
	if err := ValidateFulfillmentEvent(evt); err != nil {
		return FulfillmentEvent{}, err
	}
	return evt, nil
}

// VerifyRefundNotice verifies and parses POST /internal/ogs/refund-notice.
func (w *WebhookVerifier) VerifyRefundNotice(ctx context.Context, headers http.Header, rawBody []byte) (RefundNoticeEvent, error) {
	if err := w.Verify(ctx, headers, rawBody); err != nil {
		return RefundNoticeEvent{}, err
	}
	var evt RefundNoticeEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		return RefundNoticeEvent{}, fmt.Errorf("ogs: invalid refund-notice json: %w", err)
	}
	return evt, nil
}

// VerifySecurityAlert verifies and parses POST /internal/ogs/security-alert.
func (w *WebhookVerifier) VerifySecurityAlert(ctx context.Context, headers http.Header, rawBody []byte) (SecurityAlertEvent, error) {
	if err := w.Verify(ctx, headers, rawBody); err != nil {
		return SecurityAlertEvent{}, err
	}
	var evt SecurityAlertEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		return SecurityAlertEvent{}, fmt.Errorf("ogs: invalid security-alert json: %w", err)
	}
	return evt, nil
}

// SessionRevokedEvent matches POST /internal/ogs/session-revoked.
type SessionRevokedEvent struct {
	EventID        string   `json:"event_id"`
	EventType      string   `json:"event_type"`
	TenantID       string   `json:"tenant_id"`
	AppID          string   `json:"app_id"`
	OpenID         string   `json:"openid"`
	FamilyIDs      []string `json:"family_ids,omitempty"`
	SessionVersion int64    `json:"session_version"`
	Reason         string   `json:"reason"`
	RevokedAt      string   `json:"revoked_at"`
}

// SecurityAlertEvent matches POST /internal/ogs/security-alert.
type SecurityAlertEvent struct {
	EventID    string            `json:"event_id"`
	TenantID   string            `json:"tenant_id"`
	AppID      string            `json:"app_id"`
	OpenID     string            `json:"openid"`
	EventType  string            `json:"event_type"`
	DeviceID   string            `json:"device_id,omitempty"`
	IPHash     string            `json:"ip_hash,omitempty"`
	RiskScore  int               `json:"risk_score,omitempty"`
	OccurredAt string            `json:"occurred_at"`
	Metadata   map[string]string `json:"metadata"`
}

// TargetScope matches contracts/openapi/s2s-fulfillment.yaml TargetScope.
type TargetScope struct {
	TenantID   string `json:"tenant_id,omitempty"`
	OpenID     string `json:"openid,omitempty"`
	UserID     string `json:"user_id,omitempty"`
	ServerID   string `json:"server_id,omitempty"`
	RoleID     string `json:"role_id,omitempty"`
	ContentRef string `json:"content_ref,omitempty"`
}

// SubscriptionLifecycle matches contracts/openapi/s2s-fulfillment.yaml SubscriptionLifecycle.
type SubscriptionLifecycle struct {
	LifecycleState         string `json:"lifecycle_state"`
	ProviderSubscriptionID string `json:"provider_subscription_id"`
	OriginalTransactionID  string `json:"original_transaction_id,omitempty"`
	LinkedPurchaseToken    string `json:"linked_purchase_token,omitempty"`
	ExpiresAt              string `json:"expires_at,omitempty"`
	HasAuthoritativeExpiry bool   `json:"has_authoritative_expiry"`
	AutoRenew              bool   `json:"auto_renew"`
}

// FulfillmentEvent matches POST /internal/ogs/fulfill (contracts/openapi/s2s-fulfillment.yaml).
type FulfillmentEvent struct {
	EventID             string                 `json:"event_id"`
	EventType           string                 `json:"event_type"`
	TenantID            string                 `json:"tenant_id"`
	AppID               string                 `json:"app_id"`
	OpenID              string                 `json:"openid"`
	LegacyUID           string                 `json:"legacy_uid,omitempty"`
	WalletOwnershipMode string                 `json:"wallet_ownership_mode"`
	TargetScope         *TargetScope           `json:"target_scope,omitempty"`
	IdempotencyKey      string                 `json:"idempotency_key"`
	Source              string                 `json:"source"`
	Provider            string                 `json:"provider"`
	ProviderRef         string                 `json:"provider_ref,omitempty"`
	ProviderPaymentRef  string                 `json:"provider_payment_ref,omitempty"`
	ProviderAccountID   string                 `json:"provider_account_id,omitempty"`
	Environment         string                 `json:"environment"`
	SKUID               string                 `json:"sku_id"`
	StoreProductID      string                 `json:"store_product_id,omitempty"`
	ProductType         string                 `json:"product_type"`
	GrantPayload        map[string]any         `json:"grant_payload"`
	Subscription        *SubscriptionLifecycle `json:"subscription,omitempty"`
	Currency            string                 `json:"currency,omitempty"`
	CurrencyExponent    int                    `json:"currency_exponent,omitempty"`
	GrossFiatDec        string                 `json:"gross_fiat_dec,omitempty"`
	AmountMinorStr      string                 `json:"amount_minor_str,omitempty"`
	ExternalOrderID     string                 `json:"external_order_id"`
	AdEventID           string                 `json:"ad_event_id,omitempty"`
	OrderNo             string                 `json:"order_no,omitempty"`
	OutOrderNo          string                 `json:"out_order_no,omitempty"`
	ExtrasParams        string                 `json:"extras_params,omitempty"`
	IssuedAt            string                 `json:"issued_at"`
}

// RefundNoticeEvent matches POST /internal/ogs/refund-notice (contracts/openapi/s2s-fulfillment.yaml).
type RefundNoticeEvent struct {
	EventID                 string `json:"event_id"`
	EventType               string `json:"event_type"`
	NoticeKind              string `json:"notice_kind"`
	DisputeState            string `json:"dispute_state,omitempty"`
	TenantID                string `json:"tenant_id"`
	AppID                   string `json:"app_id"`
	OpenID                  string `json:"openid"`
	IdempotencyKey          string `json:"idempotency_key"`
	OriginalExternalOrderID string `json:"original_external_order_id"`
	OrderNo                 string `json:"order_no,omitempty"`
	Provider                string `json:"provider"`
	ProviderRef             string `json:"provider_ref,omitempty"`
	Currency                string `json:"currency"`
	CurrencyExponent        int    `json:"currency_exponent,omitempty"`
	RefundAmountDec         string `json:"refund_amount_dec"`
	RefundAmountMinorStr    string `json:"refund_amount_minor_str,omitempty"`
	IsPartial               bool   `json:"is_partial"`
	Reason                  string `json:"reason"`
	IssuedAt                string `json:"issued_at"`
}
