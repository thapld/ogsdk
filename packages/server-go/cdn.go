package ogsserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const ServerSDKVersion = "2.1.0"

var (
	ErrSignedURLInvalid = errors.New("invalid signed cdn url signature")
	ErrSignedURLExpired = errors.New("signed cdn url expired")
)

type CdnStorageProfile struct {
	ProfileID       string   `json:"profile_id"`
	TenantID        string   `json:"tenant_id"`
	AppID           string   `json:"app_id"`
	Provider        string   `json:"provider"`
	OriginEndpoint  string   `json:"origin_endpoint"`
	Bucket          string   `json:"bucket"`
	Region          string   `json:"region"`
	PathStyle       bool     `json:"path_style"`
	CDNBaseURL      string   `json:"cdn_base_url"`
	FallbackCDNURLs []string `json:"fallback_cdn_urls"`
	SigningKeyID    string   `json:"signing_key_id,omitempty"`
	PurgeProvider   string   `json:"purge_provider"`
	PurgeZoneOrURL  string   `json:"purge_zone_or_url,omitempty"`
	IsDefaultWrite  bool     `json:"is_default_write"`
	Status          string   `json:"status"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

type UpsertCdnProfileRequest struct {
	TenantID           string   `json:"tenant_id"`
	AppID              string   `json:"app_id,omitempty"`
	Provider           string   `json:"provider"`
	OriginEndpoint     string   `json:"origin_endpoint"`
	Bucket             string   `json:"bucket"`
	Region             string   `json:"region,omitempty"`
	PathStyle          *bool    `json:"path_style,omitempty"`
	CDNBaseURL         string   `json:"cdn_base_url"`
	FallbackCDNURLs    []string `json:"fallback_cdn_urls,omitempty"`
	AccessKeyID        string   `json:"access_key_id,omitempty"`
	SecretAccessKey    string   `json:"secret_access_key,omitempty"`
	SigningSecret      string   `json:"signing_secret,omitempty"`
	ClearSigningSecret bool     `json:"clear_signing_secret,omitempty"`
	SigningKeyID       string   `json:"signing_key_id,omitempty"`
	PurgeProvider      string   `json:"purge_provider,omitempty"`
	PurgeZoneOrURL     string   `json:"purge_zone_or_url,omitempty"`
	PurgeAPIToken      string   `json:"purge_api_token,omitempty"`
	ClearPurgeAPIToken bool     `json:"clear_purge_api_token,omitempty"`
	IsDefaultWrite     bool     `json:"is_default_write"`
	Status             string   `json:"status,omitempty"`
	Reason             string   `json:"reason"`
	Automated          bool     `json:"automated,omitempty"`
}

type DeleteCdnProfileRequest struct {
	TenantID  string `json:"tenant_id"`
	Reason    string `json:"reason"`
	Automated bool   `json:"automated,omitempty"`
}

type TestCdnProfileResult struct {
	ProfileID  string `json:"profile_id"`
	Reachable  bool   `json:"reachable"`
	StatusCode int    `json:"status_code"`
	LatencyMS  int64  `json:"latency_ms"`
	Message    string `json:"message"`
}

type PresignUploadRequest struct {
	TenantID         string         `json:"tenant_id"`
	AppID            string         `json:"app_id"`
	StorageProfileID string         `json:"storage_profile_id,omitempty"`
	AssetKind        string         `json:"asset_kind"`
	Visibility       string         `json:"visibility"`
	SHA256           string         `json:"sha256"`
	SizeBytes        int64          `json:"size_bytes"`
	MimeType         string         `json:"mime_type"`
	OriginalFilename string         `json:"original_filename"`
	Metadata         map[string]any `json:"metadata,omitempty"`
	TTLSeconds       int            `json:"ttl_seconds,omitempty"`
}

type PresignUploadResult struct {
	AssetID          string            `json:"asset_id"`
	StorageProfileID string            `json:"storage_profile_id"`
	Bucket           string            `json:"bucket"`
	ObjectKey        string            `json:"object_key"`
	Method           string            `json:"method"`
	UploadURL        string            `json:"upload_url"`
	RequiredHeaders  map[string]string `json:"required_headers"`
	CDNURL           string            `json:"cdn_url,omitempty"`
	FallbackCDNURLs  []string          `json:"fallback_cdn_urls"`
	ExpiresAt        string            `json:"expires_at"`
}

type InitMultipartUploadRequest struct {
	TenantID         string         `json:"tenant_id"`
	AppID            string         `json:"app_id"`
	StorageProfileID string         `json:"storage_profile_id,omitempty"`
	AssetKind        string         `json:"asset_kind"`
	Visibility       string         `json:"visibility"`
	SHA256           string         `json:"sha256"`
	SizeBytes        int64          `json:"size_bytes"`
	MimeType         string         `json:"mime_type"`
	OriginalFilename string         `json:"original_filename"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

type InitMultipartUploadResult struct {
	AssetID           string `json:"asset_id"`
	StorageProfileID  string `json:"storage_profile_id"`
	Bucket            string `json:"bucket"`
	ObjectKey         string `json:"object_key"`
	MultipartUploadID string `json:"multipart_upload_id"`
	ExpiresAt         string `json:"expires_at"`
}

type PresignMultipartPartsRequest struct {
	TenantID    string `json:"tenant_id"`
	PartNumbers []int  `json:"part_numbers"`
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
}

type PresignedPart struct {
	PartNumber int    `json:"part_number"`
	Method     string `json:"method"`
	UploadURL  string `json:"upload_url"`
	ExpiresAt  string `json:"expires_at"`
}

type PresignMultipartPartsResult struct {
	AssetID           string          `json:"asset_id"`
	MultipartUploadID string          `json:"multipart_upload_id"`
	Parts             []PresignedPart `json:"parts"`
}

type CompletedPart struct {
	PartNumber int    `json:"part_number"`
	ETag       string `json:"etag"`
}

type CompleteMultipartUploadRequest struct {
	TenantID string          `json:"tenant_id"`
	Parts    []CompletedPart `json:"parts"`
}

type CdnAssetView struct {
	AssetID          string         `json:"asset_id"`
	TenantID         string         `json:"tenant_id"`
	AppID            string         `json:"app_id"`
	StorageProfileID string         `json:"storage_profile_id"`
	Bucket           string         `json:"bucket"`
	ObjectKey        string         `json:"object_key"`
	AssetKind        string         `json:"asset_kind"`
	Visibility       string         `json:"visibility"`
	SHA256           string         `json:"sha256"`
	SizeBytes        int64          `json:"size_bytes"`
	MimeType         string         `json:"mime_type"`
	OriginalFilename string         `json:"original_filename"`
	Metadata         map[string]any `json:"metadata"`
	Status           string         `json:"status"`
	CDNURL           string         `json:"cdn_url,omitempty"`
	FallbackCDNURLs  []string       `json:"fallback_cdn_urls"`
	CacheControl     string         `json:"cache_control"`
	CreatedBy        string         `json:"created_by,omitempty"`
	CreatedAt        string         `json:"created_at"`
	UpdatedAt        string         `json:"updated_at"`
	ExpiresAt        string         `json:"expires_at,omitempty"`
	DeletedAt        string         `json:"deleted_at,omitempty"`
}

type ListCdnAssetsFilter struct {
	TenantID         string
	AppID            string
	AssetKind        string
	Visibility       string
	StorageProfileID string
	Prefix           string
	Status           string
	Cursor           string
	Limit            int
}

type ListCdnAssetsResult struct {
	Items      []CdnAssetView `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
}

type DeleteCdnAssetRequest struct {
	TenantID   string `json:"tenant_id"`
	HardDelete *bool  `json:"hard_delete,omitempty"`
	PurgeCDN   bool   `json:"purge_cdn,omitempty"`
	Reason     string `json:"reason"`
	Automated  bool   `json:"automated,omitempty"`
}

type DeleteCdnAssetResult struct {
	AssetID         string `json:"asset_id"`
	Status          string `json:"status"`
	ObjectDeleted   bool   `json:"object_deleted"`
	PurgeTriggered  bool   `json:"purge_triggered"`
	PurgeStatus     string `json:"purge_status,omitempty"`
	PurgeHTTPStatus int    `json:"purge_http_status,omitempty"`
	PurgeError      string `json:"purge_error,omitempty"`
}

type GcAbandonedUploadsResult struct {
	Scanned  int      `json:"scanned"`
	Aborted  int      `json:"aborted"`
	Deleted  int      `json:"deleted"`
	Failed   int      `json:"failed"`
	AssetIDs []string `json:"asset_ids"`
}

// CdnAdminError represents a non-2xx API response returned by the CDN admin API.
type CdnAdminError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *CdnAdminError) Error() string {
	return fmt.Sprintf("cdn admin api HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

// CdnRequestSigner optionally signs outgoing requests (e.g., gateway JWT, step-up headers, custom auth).
type CdnRequestSigner func(ctx context.Context, req *http.Request, rawBody []byte) error

type CdnAdminClientConfig struct {
	BaseURL        string
	HTTPClient     *http.Client
	DefaultHeaders map[string]string
	SignRequest    CdnRequestSigner
}

// CdnAdminClient is a zero-dependency Go stdlib client for OGS Multi-Bucket CDN administration.
type CdnAdminClient struct {
	baseURL        string
	httpClient     *http.Client
	defaultHeaders map[string]string
	signRequest    CdnRequestSigner
}

func NewCdnAdminClient(cfg CdnAdminClientConfig) (*CdnAdminClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("CdnAdminClient requires non-empty BaseURL")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	hdrs := make(map[string]string, len(cfg.DefaultHeaders))
	for k, v := range cfg.DefaultHeaders {
		hdrs[k] = v
	}
	return &CdnAdminClient{
		baseURL:        base,
		httpClient:     hc,
		defaultHeaders: hdrs,
		signRequest:    cfg.SignRequest,
	}, nil
}

func (c *CdnAdminClient) ListProfiles(ctx context.Context, tenantID, appID string) ([]CdnStorageProfile, error) {
	q := url.Values{}
	if strings.TrimSpace(tenantID) != "" {
		q.Set("tenant_id", strings.TrimSpace(tenantID))
	}
	if strings.TrimSpace(appID) != "" {
		q.Set("app_id", strings.TrimSpace(appID))
	}
	var res struct {
		Items []CdnStorageProfile `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/profiles", q, nil, "", &res); err != nil {
		return nil, err
	}
	return res.Items, nil
}

func (c *CdnAdminClient) UpsertProfile(ctx context.Context, profileID string, req UpsertCdnProfileRequest, idempotencyKey string) (CdnStorageProfile, error) {
	var out CdnStorageProfile
	err := c.doJSON(ctx, http.MethodPut, "/profiles/"+url.PathEscape(profileID), nil, req, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) DeleteProfile(ctx context.Context, profileID string, req DeleteCdnProfileRequest, idempotencyKey string) error {
	return c.doJSON(ctx, http.MethodDelete, "/profiles/"+url.PathEscape(profileID), nil, req, idempotencyKey, nil)
}

func (c *CdnAdminClient) TestProfile(ctx context.Context, profileID, tenantID string) (TestCdnProfileResult, error) {
	body := map[string]string{}
	if strings.TrimSpace(tenantID) != "" {
		body["tenant_id"] = strings.TrimSpace(tenantID)
	}
	var out TestCdnProfileResult
	err := c.doJSON(ctx, http.MethodPost, "/profiles/"+url.PathEscape(profileID)+"/test", nil, body, "", &out)
	return out, err
}

func (c *CdnAdminClient) PresignUpload(ctx context.Context, req PresignUploadRequest, idempotencyKey string) (PresignUploadResult, error) {
	var out PresignUploadResult
	err := c.doJSON(ctx, http.MethodPost, "/assets/presign-upload", nil, req, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) CompleteUpload(ctx context.Context, assetID, tenantID, idempotencyKey string) (CdnAssetView, error) {
	body := map[string]string{}
	if strings.TrimSpace(tenantID) != "" {
		body["tenant_id"] = strings.TrimSpace(tenantID)
	}
	var out CdnAssetView
	err := c.doJSON(ctx, http.MethodPost, "/assets/"+url.PathEscape(assetID)+"/complete", nil, body, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) InitMultipartUpload(ctx context.Context, req InitMultipartUploadRequest, idempotencyKey string) (InitMultipartUploadResult, error) {
	var out InitMultipartUploadResult
	err := c.doJSON(ctx, http.MethodPost, "/assets/multipart/init", nil, req, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) PresignMultipartParts(ctx context.Context, assetID string, req PresignMultipartPartsRequest) (PresignMultipartPartsResult, error) {
	var out PresignMultipartPartsResult
	err := c.doJSON(ctx, http.MethodPost, "/assets/multipart/"+url.PathEscape(assetID)+"/parts", nil, req, "", &out)
	return out, err
}

func (c *CdnAdminClient) CompleteMultipartUpload(ctx context.Context, assetID string, req CompleteMultipartUploadRequest, idempotencyKey string) (CdnAssetView, error) {
	var out CdnAssetView
	err := c.doJSON(ctx, http.MethodPost, "/assets/multipart/"+url.PathEscape(assetID)+"/complete", nil, req, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) AbortMultipartUpload(ctx context.Context, assetID, tenantID, idempotencyKey string) (CdnAssetView, error) {
	body := map[string]string{}
	if strings.TrimSpace(tenantID) != "" {
		body["tenant_id"] = strings.TrimSpace(tenantID)
	}
	var out CdnAssetView
	err := c.doJSON(ctx, http.MethodPost, "/assets/multipart/"+url.PathEscape(assetID)+"/abort", nil, body, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) ListAssets(ctx context.Context, filter ListCdnAssetsFilter) (ListCdnAssetsResult, error) {
	q := url.Values{}
	if filter.TenantID != "" {
		q.Set("tenant_id", filter.TenantID)
	}
	if filter.AppID != "" {
		q.Set("app_id", filter.AppID)
	}
	if filter.AssetKind != "" {
		q.Set("asset_kind", filter.AssetKind)
	}
	if filter.Visibility != "" {
		q.Set("visibility", filter.Visibility)
	}
	if filter.StorageProfileID != "" {
		q.Set("storage_profile_id", filter.StorageProfileID)
	}
	if filter.Prefix != "" {
		q.Set("prefix", filter.Prefix)
	}
	if filter.Status != "" {
		q.Set("status", filter.Status)
	}
	if filter.Cursor != "" {
		q.Set("cursor", filter.Cursor)
	}
	if filter.Limit > 0 {
		q.Set("limit", strconv.Itoa(filter.Limit))
	}
	var out ListCdnAssetsResult
	err := c.doJSON(ctx, http.MethodGet, "/assets", q, nil, "", &out)
	return out, err
}

func (c *CdnAdminClient) GetAsset(ctx context.Context, assetID, tenantID string) (CdnAssetView, error) {
	q := url.Values{}
	if strings.TrimSpace(tenantID) != "" {
		q.Set("tenant_id", strings.TrimSpace(tenantID))
	}
	var out CdnAssetView
	err := c.doJSON(ctx, http.MethodGet, "/assets/"+url.PathEscape(assetID), q, nil, "", &out)
	return out, err
}

func (c *CdnAdminClient) DeleteAsset(ctx context.Context, assetID string, req DeleteCdnAssetRequest, idempotencyKey string) (DeleteCdnAssetResult, error) {
	var out DeleteCdnAssetResult
	err := c.doJSON(ctx, http.MethodDelete, "/assets/"+url.PathEscape(assetID), nil, req, idempotencyKey, &out)
	return out, err
}

func (c *CdnAdminClient) GcAbandonedUploads(ctx context.Context, tenantID string, limit int) (GcAbandonedUploadsResult, error) {
	body := map[string]any{}
	if strings.TrimSpace(tenantID) != "" {
		body["tenant_id"] = strings.TrimSpace(tenantID)
	}
	if limit > 0 {
		body["limit"] = limit
	}
	var out GcAbandonedUploadsResult
	err := c.doJSON(ctx, http.MethodPost, "/assets/gc-abandoned", nil, body, "", &out)
	return out, err
}

func (c *CdnAdminClient) doJSON(ctx context.Context, method, subPath string, query url.Values, body any, idempotencyKey string, out any) error {
	fullURL := c.baseURL + subPath
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var rawBody []byte
	var reader io.Reader
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.defaultHeaders {
		req.Header.Set(k, v)
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		req.Header.Set("Idempotency-Key", strings.TrimSpace(idempotencyKey))
	}
	if c.signRequest != nil {
		if err := c.signRequest(ctx, req, rawBody); err != nil {
			return err
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &CdnAdminError{StatusCode: resp.StatusCode, Code: "HTTP_ERROR", Message: strings.TrimSpace(string(respBytes))}
		var parsed struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(respBytes, &parsed) == nil && parsed.Code != "" {
			apiErr.Code = parsed.Code
			apiErr.Message = parsed.Message
		}
		return apiErr
	}
	if out != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}

// VerifySignedCDNURL verifies an Edge HMAC-SHA256 signed CDN URL (`?exp=<unix>&kid=<kid>&sig=<base64url>`)
// in constant time against `tenant_id|app_id|object_key|exp`, and enforces that the URL path matches `objectKey`.
func VerifySignedCDNURL(signedURL, tenantID, appID, objectKey, signingSecret string, now time.Time) (keyID string, expiresAt int64, err error) {
	secret := strings.TrimSpace(signingSecret)
	if secret == "" {
		return "", 0, ErrSignedURLInvalid
	}
	u, err := url.Parse(strings.TrimSpace(signedURL))
	if err != nil || u == nil {
		return "", 0, ErrSignedURLInvalid
	}
	cleanKey := strings.TrimLeft(strings.TrimSpace(objectKey), "/")
	if cleanKey == "" {
		return "", 0, ErrSignedURLInvalid
	}
	urlPath := strings.TrimLeft(u.Path, "/")
	if urlPath != cleanKey && !strings.HasSuffix(urlPath, "/"+cleanKey) {
		return "", 0, ErrSignedURLInvalid
	}
	q := u.Query()
	expStr := strings.TrimSpace(q.Get("exp"))
	kid := strings.TrimSpace(q.Get("kid"))
	gotSig := strings.TrimSpace(q.Get("sig"))
	if expStr == "" || gotSig == "" {
		return "", 0, ErrSignedURLInvalid
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp <= 0 {
		return "", 0, ErrSignedURLInvalid
	}
	if now.UTC().Unix() > exp {
		return kid, exp, ErrSignedURLExpired
	}
	canonical := fmt.Sprintf("%s|%s|%s|%d", strings.TrimSpace(tenantID), strings.TrimSpace(appID), cleanKey, exp)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSig), []byte(wantSig)) != 1 {
		return kid, exp, ErrSignedURLInvalid
	}
	return kid, exp, nil
}
