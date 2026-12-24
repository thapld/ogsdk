package ogsserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	HeaderServiceKey = "X-OGS-Service-Key"
	HeaderRequestID  = "X-Request-Id"
	maxWalletBody    = 256 * 1024
)

var (
	positiveDecimalRE = regexp.MustCompile(`^([1-9][0-9]*(\.[0-9]{1,8})?|0\.([1-9][0-9]{0,7}|0[1-9][0-9]{0,6}|00[1-9][0-9]{0,5}|000[1-9][0-9]{0,4}|0000[1-9][0-9]{0,3}|00000[1-9][0-9]{0,2}|000000[1-9][0-9]?|0000000[1-9]))$`)
	currencyCodeRE    = regexp.MustCompile(`^[A-Z0-9_]{2,32}$`)
)

// WalletAPIError represents an RFC 7807 ProblemDetails response from OGS Managed Wallet S2S API.
type WalletAPIError struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Title  string `json:"title,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (e *WalletAPIError) Error() string {
	return fmt.Sprintf("ogs wallet error (http %d, code=%s): %s", e.Status, e.Code, e.Detail)
}

func (e *WalletAPIError) Retryable() bool {
	return e.Status == http.StatusTooManyRequests || (e.Status >= 500 && e.Status <= 599)
}

// ManagedWalletConfig configures the OGS Managed Wallet S2S client.
type ManagedWalletConfig struct {
	BaseURL        string
	ServiceKey     string
	HTTPClient     *http.Client
	MaxRetries     int
	RetryBaseDelay time.Duration
}

// ManagedWalletClient calls /internal/ogs/v1/wallet/* with strict canonical decimal strings,
// X-OGS-Service-Key auth, X-Request-Id correlation, and safe Idempotency-Key retry discipline.
type ManagedWalletClient struct {
	baseURL        string
	serviceKey     string
	httpClient     *http.Client
	maxRetries     int
	retryBaseDelay time.Duration
}

// NewManagedWalletClient creates a typed Managed Wallet S2S client.
func NewManagedWalletClient(cfg ManagedWalletConfig) (*ManagedWalletClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("ogs: BaseURL is required")
	}
	key := strings.TrimSpace(cfg.ServiceKey)
	if key == "" {
		return nil, errors.New("ogs: ServiceKey is required")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	retries := cfg.MaxRetries
	if retries < 0 {
		retries = 0
	}
	if retries > 5 {
		retries = 5
	}
	delay := cfg.RetryBaseDelay
	if delay <= 0 {
		delay = 50 * time.Millisecond
	}
	return &ManagedWalletClient{
		baseURL:        base,
		serviceKey:     key,
		httpClient:     client,
		maxRetries:     retries,
		retryBaseDelay: delay,
	}, nil
}

type WalletBalanceResponse struct {
	TenantID   string  `json:"tenant_id"`
	AppID      string  `json:"app_id"`
	OpenID     string  `json:"openid"`
	AccountID  string  `json:"account_id"`
	Currency   string  `json:"currency"`
	BalanceDec string  `json:"balance_dec"`
	UpdatedAt  *string `json:"updated_at,omitempty"`
}

type WalletDebitRequest struct {
	TenantID    string            `json:"tenant_id"`
	AppID       string            `json:"app_id"`
	OpenID      string            `json:"openid"`
	Currency    string            `json:"currency"`
	AmountDec   string            `json:"amount_dec"`
	ReasonCode  string            `json:"reason_code"`
	ReferenceID string            `json:"reference_id"`
	Memo        string            `json:"memo,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type WalletCreditRequest struct {
	TenantID    string            `json:"tenant_id"`
	AppID       string            `json:"app_id"`
	OpenID      string            `json:"openid"`
	Currency    string            `json:"currency"`
	AmountDec   string            `json:"amount_dec"`
	ReasonCode  string            `json:"reason_code"`
	ReferenceID string            `json:"reference_id"`
	Memo        string            `json:"memo,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type WalletRefundRequest struct {
	TenantID            string            `json:"tenant_id"`
	AppID               string            `json:"app_id"`
	OpenID              string            `json:"openid"`
	Currency            string            `json:"currency"`
	OriginalReferenceID string            `json:"original_reference_id"`
	ReferenceID         string            `json:"reference_id,omitempty"`
	AmountDec           string            `json:"amount_dec"`
	ReasonCode          string            `json:"reason_code"`
	Memo                string            `json:"memo,omitempty"`
	Metadata            map[string]string `json:"metadata,omitempty"`
}

type WalletMutationResponse struct {
	LedgerTxID       string `json:"ledger_tx_id"`
	IdempotentReplay bool   `json:"idempotent_replay"`
	TenantID         string `json:"tenant_id"`
	AppID            string `json:"app_id"`
	OpenID           string `json:"openid"`
	Currency         string `json:"currency"`
	AmountDec        string `json:"amount_dec"`
	BalanceDec       string `json:"balance_dec"`
	CommittedAt      string `json:"committed_at"`
}

// GetBalance queries GET /internal/ogs/v1/wallet/balance.
func (c *ManagedWalletClient) GetBalance(ctx context.Context, tenantID, appID, openID, currency string) (WalletBalanceResponse, error) {
	if tenantID == "" || appID == "" || openID == "" || !currencyCodeRE.MatchString(currency) {
		return WalletBalanceResponse{}, errors.New("ogs: invalid balance query parameters")
	}
	q := url.Values{}
	q.Set("tenant_id", tenantID)
	q.Set("app_id", appID)
	q.Set("openid", openID)
	q.Set("currency", currency)

	var out WalletBalanceResponse
	if err := c.doJSON(ctx, http.MethodGet, "/internal/ogs/v1/wallet/balance?"+q.Encode(), nil, "", &out); err != nil {
		return WalletBalanceResponse{}, err
	}
	return out, nil
}

// Debit calls POST /internal/ogs/v1/wallet/debit with strict decimal string & Idempotency-Key validation.
func (c *ManagedWalletClient) Debit(ctx context.Context, req WalletDebitRequest, idempotencyKey string) (WalletMutationResponse, error) {
	if err := validateMutation(req.TenantID, req.AppID, req.OpenID, req.Currency, req.AmountDec, req.ReasonCode, idempotencyKey); err != nil {
		return WalletMutationResponse{}, err
	}
	if strings.TrimSpace(req.ReferenceID) == "" {
		return WalletMutationResponse{}, errors.New("ogs: reference_id is required for debit")
	}
	var out WalletMutationResponse
	if err := c.doJSON(ctx, http.MethodPost, "/internal/ogs/v1/wallet/debit", req, idempotencyKey, &out); err != nil {
		return WalletMutationResponse{}, err
	}
	return out, nil
}

// Credit calls POST /internal/ogs/v1/wallet/credit with strict decimal string & Idempotency-Key validation.
func (c *ManagedWalletClient) Credit(ctx context.Context, req WalletCreditRequest, idempotencyKey string) (WalletMutationResponse, error) {
	if err := validateMutation(req.TenantID, req.AppID, req.OpenID, req.Currency, req.AmountDec, req.ReasonCode, idempotencyKey); err != nil {
		return WalletMutationResponse{}, err
	}
	if strings.TrimSpace(req.ReferenceID) == "" {
		return WalletMutationResponse{}, errors.New("ogs: reference_id is required for credit")
	}
	var out WalletMutationResponse
	if err := c.doJSON(ctx, http.MethodPost, "/internal/ogs/v1/wallet/credit", req, idempotencyKey, &out); err != nil {
		return WalletMutationResponse{}, err
	}
	return out, nil
}

// Refund calls POST /internal/ogs/v1/wallet/refund with strict decimal string & Idempotency-Key validation.
func (c *ManagedWalletClient) Refund(ctx context.Context, req WalletRefundRequest, idempotencyKey string) (WalletMutationResponse, error) {
	if err := validateMutation(req.TenantID, req.AppID, req.OpenID, req.Currency, req.AmountDec, req.ReasonCode, idempotencyKey); err != nil {
		return WalletMutationResponse{}, err
	}
	if strings.TrimSpace(req.OriginalReferenceID) == "" {
		return WalletMutationResponse{}, errors.New("ogs: original_reference_id is required for refund")
	}
	var out WalletMutationResponse
	if err := c.doJSON(ctx, http.MethodPost, "/internal/ogs/v1/wallet/refund", req, idempotencyKey, &out); err != nil {
		return WalletMutationResponse{}, err
	}
	return out, nil
}

func validateMutation(tenantID, appID, openID, currency, amountDec, reasonCode, idemKey string) error {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(appID) == "" || strings.TrimSpace(openID) == "" {
		return errors.New("ogs: tenant_id, app_id, and openid are required")
	}
	if !currencyCodeRE.MatchString(currency) {
		return fmt.Errorf("ogs: invalid currency code %q", currency)
	}
	if !positiveDecimalRE.MatchString(amountDec) {
		return fmt.Errorf("ogs: amount_dec %q must be a positive canonical decimal string (scale <= 8)", amountDec)
	}
	if strings.TrimSpace(reasonCode) == "" {
		return errors.New("ogs: reason_code is required")
	}
	if len(idemKey) < 8 || len(idemKey) > 128 {
		return errors.New("ogs: Idempotency-Key must be between 8 and 128 characters")
	}
	return nil
}

func (c *ManagedWalletClient) doJSON(ctx context.Context, method, pathAndQuery string, body any, idempotencyKey string, dst any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	reqID := generateRequestID()
	maxAttempts := c.maxRetries + 1
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+pathAndQuery, reader)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set(HeaderServiceKey, c.serviceKey)
		req.Header.Set(HeaderRequestID, reqID)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idempotencyKey != "" {
			req.Header.Set(HeaderIdempotencyKey, idempotencyKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt+1 < maxAttempts {
				if err := sleepCtx(ctx, c.retryBaseDelay<<attempt); err != nil {
					return err
				}
				continue
			}
			return lastErr
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWalletBody))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt+1 < maxAttempts {
				if err := sleepCtx(ctx, c.retryBaseDelay<<attempt); err != nil {
					return err
				}
				continue
			}
			return lastErr
		}

		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			return json.Unmarshal(respBytes, dst)
		}

		apiErr := parseWalletError(resp.StatusCode, respBytes)
		if apiErr.Retryable() && attempt+1 < maxAttempts {
			lastErr = apiErr
			if err := sleepCtx(ctx, c.retryBaseDelay<<attempt); err != nil {
				return err
			}
			continue
		}
		return apiErr
	}
	return lastErr
}

func parseWalletError(status int, body []byte) *WalletAPIError {
	var parsed struct {
		Code    string `json:"code"`
		Title   string `json:"title"`
		Detail  string `json:"detail"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		detail := parsed.Detail
		if detail == "" {
			detail = parsed.Message
		}
		code := parsed.Code
		if code == "" {
			code = fmt.Sprintf("HTTP_%d", status)
		}
		return &WalletAPIError{
			Status: status,
			Code:   code,
			Title:  parsed.Title,
			Detail: detail,
		}
	}
	return &WalletAPIError{
		Status: status,
		Code:   fmt.Sprintf("HTTP_%d", status),
		Detail: string(body),
	}
}

func generateRequestID() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return "req_" + hex.EncodeToString(buf[:])
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
