package ogsserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCdnAdminClientAndVerifySignedCDNURL(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Signed-By") != "test-signer" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cdn/profiles":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []CdnStorageProfile{{ProfileID: "p1", TenantID: "t1"}}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/cdn/profiles/p1":
			_ = json.NewEncoder(w).Encode(CdnStorageProfile{ProfileID: "p1", TenantID: "t1", IsDefaultWrite: true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/presign-upload":
			_ = json.NewEncoder(w).Encode(PresignUploadResult{AssetID: "ast_1", Method: "PUT", UploadURL: "https://origin.example.com/u1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/ast_1/complete":
			_ = json.NewEncoder(w).Encode(CdnAssetView{AssetID: "ast_1", Status: "ACTIVE"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/multipart/init":
			_ = json.NewEncoder(w).Encode(InitMultipartUploadResult{AssetID: "ast_2", MultipartUploadID: "mpu_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/multipart/ast_2/parts":
			_ = json.NewEncoder(w).Encode(PresignMultipartPartsResult{AssetID: "ast_2", MultipartUploadID: "mpu_1", Parts: []PresignedPart{{PartNumber: 1, Method: "PUT", UploadURL: "https://origin.example.com/p1"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/multipart/ast_2/complete":
			_ = json.NewEncoder(w).Encode(CdnAssetView{AssetID: "ast_2", Status: "ACTIVE"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cdn/assets/multipart/ast_2/abort":
			_ = json.NewEncoder(w).Encode(CdnAssetView{AssetID: "ast_2", Status: "DELETED"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cdn/assets":
			_ = json.NewEncoder(w).Encode(ListCdnAssetsResult{Items: []CdnAssetView{{AssetID: "ast_1", Status: "ACTIVE"}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/cdn/assets/ast_1":
			_ = json.NewEncoder(w).Encode(DeleteCdnAssetResult{AssetID: "ast_1", Status: "DELETED", ObjectDeleted: true})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/cdn/profiles/p1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewCdnAdminClient(CdnAdminClientConfig{
		BaseURL:    srv.URL + "/v1/cdn",
		HTTPClient: srv.Client(),
		SignRequest: func(_ context.Context, req *http.Request, _ []byte) error {
			req.Header.Set("X-Signed-By", "test-signer")
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewCdnAdminClient: %v", err)
	}

	ctx := context.Background()
	profs, err := client.ListProfiles(ctx, "t1", "")
	if err != nil || len(profs) != 1 {
		t.Fatalf("ListProfiles failed: %v %+v", err, profs)
	}
	if _, err := client.UpsertProfile(ctx, "p1", UpsertCdnProfileRequest{TenantID: "t1", Provider: "RUSTFS", Reason: "init profile"}, "idem-1"); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	pre, err := client.PresignUpload(ctx, PresignUploadRequest{TenantID: "t1", AppID: "a1", AssetKind: "ART", Visibility: "PUBLIC_CACHEABLE", SHA256: strings.Repeat("a", 64)}, "idem-2")
	if err != nil || pre.AssetID != "ast_1" {
		t.Fatalf("PresignUpload: %v %+v", err, pre)
	}
	if _, err := client.CompleteUpload(ctx, "ast_1", "t1", "idem-3"); err != nil {
		t.Fatalf("CompleteUpload: %v", err)
	}
	if _, err := client.InitMultipartUpload(ctx, InitMultipartUploadRequest{TenantID: "t1", AppID: "a1"}, "idem-4"); err != nil {
		t.Fatalf("InitMultipartUpload: %v", err)
	}
	if _, err := client.PresignMultipartParts(ctx, "ast_2", PresignMultipartPartsRequest{TenantID: "t1", PartNumbers: []int{1}}); err != nil {
		t.Fatalf("PresignMultipartParts: %v", err)
	}
	if _, err := client.CompleteMultipartUpload(ctx, "ast_2", CompleteMultipartUploadRequest{TenantID: "t1", Parts: []CompletedPart{{PartNumber: 1, ETag: `"e1"`}}}, "idem-5"); err != nil {
		t.Fatalf("CompleteMultipartUpload: %v", err)
	}
	if _, err := client.AbortMultipartUpload(ctx, "ast_2", "t1", "idem-6"); err != nil {
		t.Fatalf("AbortMultipartUpload: %v", err)
	}
	if listed, err := client.ListAssets(ctx, ListCdnAssetsFilter{TenantID: "t1"}); err != nil || len(listed.Items) != 1 {
		t.Fatalf("ListAssets: %v %+v", err, listed)
	}
	if _, err := client.DeleteAsset(ctx, "ast_1", DeleteCdnAssetRequest{TenantID: "t1", Reason: "cleanup asset"}, "idem-7"); err != nil {
		t.Fatalf("DeleteAsset: %v", err)
	}
	if err := client.DeleteProfile(ctx, "p1", DeleteCdnProfileRequest{TenantID: "t1", Reason: "retire profile"}, "idem-8"); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}

	// Verify signed CDN URL helper
	secret := "edge-hmac-secret"
	exp := int64(1900000000)
	key := "private/a/t1/a1/video_hls/ab/abc-seg01.ts"
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(fmt.Sprintf("t1|a1|%s|%d", key, exp)))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	signedURL := fmt.Sprintf("https://cdn.example.com/%s?exp=%d&kid=k1&sig=%s", key, exp, sig)

	kid, gotExp, err := VerifySignedCDNURL(signedURL, "t1", "a1", key, secret, time.Unix(exp-5, 0))
	if err != nil || kid != "k1" || gotExp != exp {
		t.Fatalf("VerifySignedCDNURL failed: kid=%q exp=%d err=%v", kid, gotExp, err)
	}
	if _, _, err := VerifySignedCDNURL(signedURL, "t1", "a1", key, secret, time.Unix(exp+5, 0)); !errors.Is(err, ErrSignedURLExpired) {
		t.Fatalf("expected ErrSignedURLExpired, got %v", err)
	}
	if _, _, err := VerifySignedCDNURL(signedURL, "t1", "a2", key, secret, time.Unix(exp-5, 0)); !errors.Is(err, ErrSignedURLInvalid) {
		t.Fatalf("expected ErrSignedURLInvalid, got %v", err)
	}
	wrongPathURL := strings.Replace(signedURL, "abc-seg01.ts", "other-seg.ts", 1)
	if _, _, err := VerifySignedCDNURL(wrongPathURL, "t1", "a1", key, secret, time.Unix(exp-5, 0)); !errors.Is(err, ErrSignedURLInvalid) {
		t.Fatalf("expected ErrSignedURLInvalid for path mismatch, got %v", err)
	}
}
