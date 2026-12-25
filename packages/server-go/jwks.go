package ogsserver

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	DefaultIssuer         = "https://auth.ogs.internal"
	DefaultJWTLeeway      = 30 * time.Second
	DefaultJWKSCacheTTL   = 5 * time.Minute
	DefaultRefetchBackoff = 5 * time.Second
	RequiredJWTAlg        = "EdDSA"
	RequiredAccessJWTTyp  = "at+jwt"
	maxJWKSResponseBytes  = 256 * 1024
)

var (
	ErrInvalidToken    = errors.New("ogs: invalid access token")
	ErrTokenExpired    = errors.New("ogs: access token expired")
	ErrTokenRevoked    = errors.New("ogs: access token session version revoked")
	ErrUnknownKeyID    = errors.New("ogs: unknown jwks key id")
	ErrJWKSFetchFailed = errors.New("ogs: failed to fetch jwks")
)

// AccessClaims represents verified OGS EdDSA player access token claims.
type AccessClaims struct {
	Issuer         string   `json:"iss"`
	Audience       []string `json:"aud"`
	Subject        string   `json:"sub"`
	TenantID       string   `json:"tenant_id"`
	AppID          string   `json:"app_id"`
	Role           string   `json:"role"`
	SessionVersion int64    `json:"sv"`
	IsGuest        bool     `json:"is_guest,omitempty"`
	LegacyUID      string   `json:"legacy_uid,omitempty"`
	AMR            []string `json:"amr,omitempty"`
	IssuedAt       int64    `json:"iat"`
	NotBefore      int64    `json:"nbf,omitempty"`
	ExpiresAt      int64    `json:"exp"`
	JWTID          string   `json:"jti,omitempty"`
}

// JWKSVerifierConfig configures local zero-hop EdDSA JWT verification.
type JWKSVerifierConfig struct {
	JWKSURL         string
	ExpectedIssuer  string
	ExpectedAud     string
	ExpectedTenant  string
	ExpectedApp     string
	Leeway          time.Duration
	CacheTTL        time.Duration
	RefetchCooldown time.Duration
	HTTPClient      *http.Client
	StaticKeys      map[string]ed25519.PublicKey
	Now             func() time.Time
}

type jwksDocument struct {
	Keys []struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		Kid string `json:"kid"`
		X   string `json:"x"`
	} `json:"keys"`
}

type jwksRefreshCall struct {
	done chan struct{}
	err  error
}

// JWKSVerifier fetches and caches /.well-known/jwks.json, verifies EdDSA at+jwt tokens,
// auto-refetches on unknown kid, and enforces session-version (sv) revocation locally.
type JWKSVerifier struct {
	jwksURL         string
	expectedIssuer  string
	expectedAud     string
	expectedTenant  string
	expectedApp     string
	leeway          time.Duration
	cacheTTL        time.Duration
	refetchCooldown time.Duration
	httpClient      *http.Client
	now             func() time.Time

	mu             sync.RWMutex
	staticKeys     map[string]ed25519.PublicKey
	fetchedKeys    map[string]ed25519.PublicKey
	lastFetch      time.Time
	lastAttempt    time.Time
	minSVByAccount map[string]int64

	refreshMu sync.Mutex
	inFlight  *jwksRefreshCall
}

// NewJWKSVerifier constructs a zero-dependency EdDSA JWKS verifier.
func NewJWKSVerifier(cfg JWKSVerifierConfig) (*JWKSVerifier, error) {
	if strings.TrimSpace(cfg.JWKSURL) == "" && len(cfg.StaticKeys) == 0 {
		return nil, errors.New("ogs: either JWKSURL or StaticKeys is required")
	}
	iss := strings.TrimSpace(cfg.ExpectedIssuer)
	if iss == "" {
		iss = DefaultIssuer
	}
	leeway := cfg.Leeway
	if leeway <= 0 {
		leeway = DefaultJWTLeeway
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	cooldown := cfg.RefetchCooldown
	if cooldown <= 0 {
		cooldown = DefaultRefetchBackoff
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	staticKeys := make(map[string]ed25519.PublicKey, len(cfg.StaticKeys))
	for k, pub := range cfg.StaticKeys {
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ogs: invalid ed25519 public key length for kid %q", k)
		}
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, pub)
		staticKeys[k] = cp
	}
	return &JWKSVerifier{
		jwksURL:         strings.TrimSpace(cfg.JWKSURL),
		expectedIssuer:  iss,
		expectedAud:     strings.TrimSpace(cfg.ExpectedAud),
		expectedTenant:  strings.TrimSpace(cfg.ExpectedTenant),
		expectedApp:     strings.TrimSpace(cfg.ExpectedApp),
		leeway:          leeway,
		cacheTTL:        ttl,
		refetchCooldown: cooldown,
		httpClient:      client,
		now:             nowFn,
		staticKeys:      staticKeys,
		fetchedKeys:     make(map[string]ed25519.PublicKey),
		minSVByAccount:  make(map[string]int64),
	}, nil
}

// RevokeBelow records a minimum valid session_version (sv) for (tenantID, openID).
// Any JWT with claims.sv < minSessionVersion is rejected immediately.
func (v *JWKSVerifier) RevokeBelow(tenantID, openID string, minSessionVersion int64) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(openID) == "" || minSessionVersion <= 0 {
		return
	}
	key := tenantID + "|" + openID
	v.mu.Lock()
	defer v.mu.Unlock()
	if cur, ok := v.minSVByAccount[key]; !ok || minSessionVersion > cur {
		v.minSVByAccount[key] = minSessionVersion
	}
}

// ApplySessionRevokedEvent updates the local sv revocation cache from a verified webhook event.
func (v *JWKSVerifier) ApplySessionRevokedEvent(evt SessionRevokedEvent) {
	v.RevokeBelow(evt.TenantID, evt.OpenID, evt.SessionVersion)
}

// GetPublicKey returns a cached Ed25519 public key for kid, refreshing JWKS if stale or unknown.
// Concurrent cold lookups deduplicate via single-flight and failed fetches honor RefetchCooldown.
func (v *JWKSVerifier) GetPublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return nil, ErrUnknownKeyID
	}
	if pub, ok := v.staticKeys[kid]; ok {
		return pub, nil
	}
	now := v.now()
	v.mu.RLock()
	pub, ok := v.fetchedKeys[kid]
	stale := v.jwksURL != "" && (v.lastFetch.IsZero() || now.Sub(v.lastFetch) >= v.cacheTTL)
	canAttempt := v.jwksURL != "" && (v.lastAttempt.IsZero() || now.Sub(v.lastAttempt) >= v.refetchCooldown)
	v.mu.RUnlock()

	if ok && !stale {
		return pub, nil
	}
	if v.jwksURL == "" {
		return nil, ErrUnknownKeyID
	}
	if !canAttempt {
		if ok {
			return pub, nil
		}
		return nil, ErrUnknownKeyID
	}

	if err := v.refreshSingleFlight(ctx, kid); err != nil {
		if ok {
			return pub, nil
		}
		return nil, err
	}
	v.mu.RLock()
	pub, ok = v.fetchedKeys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, ErrUnknownKeyID
	}
	return pub, nil
}

func (v *JWKSVerifier) refreshSingleFlight(ctx context.Context, wantedKid string) error {
	v.refreshMu.Lock()
	if call := v.inFlight; call != nil {
		v.refreshMu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Re-check under lock in case another goroutine just completed a fetch.
	now := v.now()
	v.mu.RLock()
	_, hasKid := v.fetchedKeys[wantedKid]
	fresh := !v.lastFetch.IsZero() && now.Sub(v.lastFetch) < v.cacheTTL
	withinCooldown := !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < v.refetchCooldown
	v.mu.RUnlock()
	if (hasKid && fresh) || withinCooldown {
		v.refreshMu.Unlock()
		return nil
	}

	call := &jwksRefreshCall{done: make(chan struct{})}
	v.inFlight = call
	v.refreshMu.Unlock()

	v.startDetachedRefresh(ctx, call)

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RefreshJWKS fetches /.well-known/jwks.json via single-flight and updates the local Ed25519 key cache.
// The underlying HTTP fetch is detached from any single caller's cancellation with a bounded 5s timeout.
func (v *JWKSVerifier) RefreshJWKS(ctx context.Context) error {
	if v.jwksURL == "" {
		return nil
	}
	v.refreshMu.Lock()
	if call := v.inFlight; call != nil {
		v.refreshMu.Unlock()
		select {
		case <-call.done:
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	call := &jwksRefreshCall{done: make(chan struct{})}
	v.inFlight = call
	v.refreshMu.Unlock()

	v.startDetachedRefresh(ctx, call)

	select {
	case <-call.done:
		return call.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (v *JWKSVerifier) startDetachedRefresh(callerCtx context.Context, call *jwksRefreshCall) {
	go func() {
		baseCtx := callerCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		defer cancel()

		err := v.fetchAndStoreJWKS(fetchCtx)

		v.refreshMu.Lock()
		call.err = err
		close(call.done)
		if v.inFlight == call {
			v.inFlight = nil
		}
		v.refreshMu.Unlock()
	}()
}

func (v *JWKSVerifier) fetchAndStoreJWKS(ctx context.Context) error {
	defer func() {
		v.mu.Lock()
		v.lastAttempt = v.now()
		v.mu.Unlock()
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJWKSFetchFailed, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJWKSFetchFailed, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: unexpected HTTP %d", ErrJWKSFetchFailed, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseBytes))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJWKSFetchFailed, err)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("%w: malformed jwks json", ErrJWKSFetchFailed)
	}
	parsed := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Alg != RequiredJWTAlg || strings.TrimSpace(k.Kid) == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(k.X))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		parsed[k.Kid] = ed25519.PublicKey(raw)
	}
	if len(parsed) == 0 {
		return fmt.Errorf("%w: jwks contained no valid Ed25519 keys", ErrJWKSFetchFailed)
	}
	now := v.now()
	v.mu.Lock()
	// Atomically replace fetched keys so signing keys removed from JWKS are immediately evicted.
	v.fetchedKeys = parsed
	v.lastFetch = now
	v.lastAttempt = now
	v.mu.Unlock()
	return nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type rawClaimsPayload struct {
	Issuer         string          `json:"iss"`
	Audience       json.RawMessage `json:"aud"`
	Subject        string          `json:"sub"`
	TenantID       string          `json:"tenant_id"`
	AppID          string          `json:"app_id"`
	Role           string          `json:"role"`
	SessionVersion int64           `json:"sv"`
	IsGuest        bool            `json:"is_guest"`
	LegacyUID      string          `json:"legacy_uid"`
	AMR            []string        `json:"amr"`
	IssuedAt       int64           `json:"iat"`
	NotBefore      int64           `json:"nbf"`
	ExpiresAt      int64           `json:"exp"`
	JWTID          string          `json:"jti"`
}

// VerifyAccessToken verifies an OGS EdDSA at+jwt access token locally with zero-hop crypto,
// checking alg, typ, kid, Ed25519 signature, iss, aud, tenant_id, app_id, leeway, and sv revocation.
func (v *JWKSVerifier) VerifyAccessToken(ctx context.Context, rawToken string) (AccessClaims, error) {
	token := strings.TrimSpace(rawToken)
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return AccessClaims{}, ErrInvalidToken
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return AccessClaims{}, ErrInvalidToken
	}
	if hdr.Alg != RequiredJWTAlg || hdr.Typ != RequiredAccessJWTTyp || strings.TrimSpace(hdr.Kid) == "" {
		return AccessClaims{}, ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return AccessClaims{}, ErrInvalidToken
	}

	pub, err := v.GetPublicKey(ctx, hdr.Kid)
	if err != nil {
		return AccessClaims{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}

	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sigBytes) {
		return AccessClaims{}, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}
	var raw rawClaimsPayload
	if err := json.Unmarshal(payloadBytes, &raw); err != nil {
		return AccessClaims{}, ErrInvalidToken
	}
	auds, err := parseAudience(raw.Audience)
	if err != nil {
		return AccessClaims{}, ErrInvalidToken
	}

	nowSec := v.now().Unix()
	leewaySec := int64(v.leeway / time.Second)
	if raw.ExpiresAt <= 0 || nowSec > raw.ExpiresAt+leewaySec {
		return AccessClaims{}, ErrTokenExpired
	}
	if raw.NotBefore > 0 && nowSec+leewaySec < raw.NotBefore {
		return AccessClaims{}, ErrInvalidToken
	}
	if raw.IssuedAt > 0 && nowSec+leewaySec < raw.IssuedAt {
		return AccessClaims{}, ErrInvalidToken
	}
	if raw.Issuer != v.expectedIssuer {
		return AccessClaims{}, ErrInvalidToken
	}
	if v.expectedAud != "" && !slices.Contains(auds, v.expectedAud) {
		return AccessClaims{}, ErrInvalidToken
	}
	if v.expectedTenant != "" && raw.TenantID != v.expectedTenant {
		return AccessClaims{}, ErrInvalidToken
	}
	if v.expectedApp != "" && raw.AppID != v.expectedApp {
		return AccessClaims{}, ErrInvalidToken
	}
	if strings.TrimSpace(raw.Subject) == "" || strings.TrimSpace(raw.TenantID) == "" || raw.SessionVersion < 1 {
		return AccessClaims{}, ErrInvalidToken
	}

	// Enforce local session_version (sv) minimum revocation cache.
	v.mu.RLock()
	minSV := v.minSVByAccount[raw.TenantID+"|"+raw.Subject]
	v.mu.RUnlock()
	if minSV > 0 && raw.SessionVersion < minSV {
		return AccessClaims{}, ErrTokenRevoked
	}

	return AccessClaims{
		Issuer:         raw.Issuer,
		Audience:       auds,
		Subject:        raw.Subject,
		TenantID:       raw.TenantID,
		AppID:          raw.AppID,
		Role:           raw.Role,
		SessionVersion: raw.SessionVersion,
		IsGuest:        raw.IsGuest,
		LegacyUID:      raw.LegacyUID,
		AMR:            raw.AMR,
		IssuedAt:       raw.IssuedAt,
		NotBefore:      raw.NotBefore,
		ExpiresAt:      raw.ExpiresAt,
		JWTID:          raw.JWTID,
	}, nil
}

func parseAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		if single == "" {
			return nil, nil
		}
		return []string{single}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	return nil, errors.New("invalid aud claim")
}
