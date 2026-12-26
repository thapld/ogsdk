use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use ogs_server_sdk::transport::TransportError;
use ogs_server_sdk::{
    CdnAdminClient, CompleteMultipartUploadRequest, CompletedPart, DeleteCdnAssetRequest,
    DeleteCdnProfileRequest, HttpRequest, HttpResponse, HttpTransport, ListCdnAssetsFilter,
    PresignMultipartPartsRequest, PresignUploadRequest, SignedCdnUrlError, UpsertCdnProfileRequest,
    verify_signed_cdn_url,
};
use sha2::Sha256;

struct MockCdnTransport;

#[async_trait]
impl HttpTransport for MockCdnTransport {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        let body = if req.method == "GET" && req.url.contains("/profiles") {
            serde_json::json!({
                "items": [{
                    "profile_id": "p1",
                    "tenant_id": "t1",
                    "app_id": "*",
                    "provider": "CLOUDFLARE_R2",
                    "origin_endpoint": "https://r2.example.com",
                    "bucket": "assets",
                    "region": "auto",
                    "path_style": true,
                    "cdn_base_url": "https://cdn.example.com",
                    "fallback_cdn_urls": [],
                    "purge_provider": "NONE",
                    "is_default_write": true,
                    "status": "ACTIVE",
                    "created_at": "2026-12-26T00:00:00Z",
                    "updated_at": "2026-12-26T00:00:00Z"
                }]
            })
        } else if req.method == "POST" && req.url.ends_with("/profiles/p1/test") {
            serde_json::json!({
                "profile_id": "p1",
                "reachable": true,
                "status_code": 200,
                "latency_ms": 12,
                "message": "bucket reachable"
            })
        } else if req.method == "PUT" && req.url.contains("/profiles/p1") {
            serde_json::json!({
                "profile_id": "p1",
                "tenant_id": "t1",
                "app_id": "*",
                "provider": "CLOUDFLARE_R2",
                "origin_endpoint": "https://r2.example.com",
                "bucket": "assets",
                "region": "auto",
                "path_style": true,
                "cdn_base_url": "https://cdn.example.com",
                "fallback_cdn_urls": null,
                "purge_provider": "NONE",
                "is_default_write": true,
                "status": "ACTIVE",
                "created_at": "2026-12-26T00:00:00Z",
                "updated_at": "2026-12-26T00:00:00Z"
            })
        } else if req.method == "POST" && req.url.ends_with("/assets/gc-abandoned") {
            serde_json::json!({
                "scanned": 2,
                "aborted": 1,
                "deleted": 2,
                "failed": 0,
                "asset_ids": ["ast_old_1", "ast_old_2"]
            })
        } else if req.method == "GET" && req.url.contains("/assets/ast_1") {
            serde_json::json!({
                "asset_id": "ast_1",
                "tenant_id": "t1",
                "app_id": "a1",
                "storage_profile_id": "p1",
                "bucket": "assets",
                "object_key": "public/a/t1/a1/art/ab/abc-hero.webp",
                "asset_kind": "ART",
                "visibility": "PUBLIC_CACHEABLE",
                "sha256": "a".repeat(64),
                "size_bytes": 128,
                "mime_type": "image/webp",
                "original_filename": "hero.webp",
                "metadata": {"width": 1024},
                "status": "ACTIVE",
                "cdn_url": "https://cdn.example.com/public/a/t1/a1/art/ab/abc-hero.webp",
                "fallback_cdn_urls": null,
                "cache_control": "public, max-age=31536000, immutable",
                "created_at": "2026-12-26T00:00:00Z",
                "updated_at": "2026-12-26T00:00:00Z"
            })
        } else if req.method == "POST" && req.url.ends_with("/assets/presign-upload") {
            serde_json::json!({
                "asset_id": "ast_1",
                "storage_profile_id": "p1",
                "bucket": "assets",
                "object_key": "public/a/t1/a1/art/ab/abc-hero.webp",
                "method": "PUT",
                "upload_url": "https://r2.example.com/assets/public/a/t1/a1/art/ab/abc-hero.webp",
                "required_headers": {},
                "cdn_url": "https://cdn.example.com/public/a/t1/a1/art/ab/abc-hero.webp",
                "fallback_cdn_urls": [],
                "expires_at": "2026-12-26T01:00:00Z"
            })
        } else if req.method == "POST" && req.url.ends_with("/assets/multipart/init") {
            serde_json::json!({
                "asset_id": "ast_2",
                "storage_profile_id": "p1",
                "bucket": "assets",
                "object_key": "private/a/t1/a1/video_hls/ab/abc-seg.ts",
                "multipart_upload_id": "mpu_1",
                "expires_at": "2026-12-27T00:00:00Z"
            })
        } else if req.method == "POST" && req.url.ends_with("/assets/multipart/ast_2/parts") {
            serde_json::json!({
                "asset_id": "ast_2",
                "multipart_upload_id": "mpu_1",
                "parts": [{
                    "part_number": 1,
                    "method": "PUT",
                    "upload_url": "https://r2.example.com/part1",
                    "expires_at": "2026-12-26T01:00:00Z"
                }]
            })
        } else if req.method == "GET" && req.url.contains("/assets") {
            serde_json::json!({ "items": [] })
        } else if req.method == "DELETE" && req.url.contains("/assets/ast_1") {
            serde_json::json!({
                "asset_id": "ast_1",
                "status": "DELETED",
                "object_deleted": true,
                "purge_triggered": false
            })
        } else if req.method == "DELETE" && req.url.contains("/profiles/p1") {
            serde_json::json!({ "deleted": true })
        } else {
            serde_json::json!({
                "asset_id": "ast_1",
                "tenant_id": "t1",
                "app_id": "a1",
                "storage_profile_id": "p1",
                "bucket": "assets",
                "object_key": "public/a/t1/a1/art/ab/abc-hero.webp",
                "asset_kind": "ART",
                "visibility": "PUBLIC_CACHEABLE",
                "sha256": "a".repeat(64),
                "size_bytes": 128,
                "mime_type": "image/webp",
                "original_filename": "hero.webp",
                "metadata": {},
                "status": "ACTIVE",
                "cdn_url": "https://cdn.example.com/public/a/t1/a1/art/ab/abc-hero.webp",
                "fallback_cdn_urls": [],
                "cache_control": "public, max-age=31536000, immutable",
                "created_at": "2026-12-26T00:00:00Z",
                "updated_at": "2026-12-26T00:00:00Z"
            })
        };

        Ok(HttpResponse {
            status: 200,
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        })
    }
}

#[tokio::test]
async fn cdn_admin_client_and_signed_url_verifier() {
    let client = CdnAdminClient::with_transport(
        "https://admin.example.com/v1/cdn",
        HashMap::new(),
        Arc::new(MockCdnTransport),
    )
    .expect("create client");

    let profs = client.list_profiles(Some("t1"), None).await.expect("list");
    assert_eq!(profs.len(), 1);

    let upserted = client
        .upsert_profile(
            "p1",
            &UpsertCdnProfileRequest {
                tenant_id: "t1".into(),
                app_id: None,
                provider: "CLOUDFLARE_R2".into(),
                origin_endpoint: "https://r2.example.com".into(),
                bucket: "assets".into(),
                region: None,
                path_style: None,
                cdn_base_url: "https://cdn.example.com".into(),
                fallback_cdn_urls: vec![],
                access_key_id: Some("ak".into()),
                secret_access_key: Some("sk".into()),
                signing_secret: None,
                clear_signing_secret: None,
                signing_key_id: None,
                purge_provider: None,
                purge_zone_or_url: None,
                purge_api_token: None,
                clear_purge_api_token: None,
                is_default_write: true,
                status: None,
                reason: "Configure studio bucket".into(),
            },
            Some("idem-1"),
        )
        .await
        .expect("upsert tolerating null fallback_cdn_urls");
    assert!(upserted.fallback_cdn_urls.is_empty());

    let tested = client
        .test_profile("p1", Some("t1"))
        .await
        .expect("test_profile");
    assert!(tested.reachable);
    assert_eq!(tested.status_code, 200);

    let req = PresignUploadRequest {
        tenant_id: "t1".into(),
        app_id: "a1".into(),
        storage_profile_id: None,
        asset_kind: "ART".into(),
        visibility: "PUBLIC_CACHEABLE".into(),
        sha256: "a".repeat(64),
        size_bytes: 128,
        mime_type: "image/webp".into(),
        original_filename: "hero.webp".into(),
        metadata: None,
        ttl_seconds: None,
    };
    let pre = client
        .presign_upload(&req, Some("idem-2"))
        .await
        .expect("presign");
    assert_eq!(pre.asset_id, "ast_1");
    let _ = client
        .complete_upload("ast_1", Some("t1"), Some("idem-3"))
        .await
        .expect("complete");

    let mpu = client
        .init_multipart_upload(&req, Some("idem-4"))
        .await
        .expect("init mpu");
    assert_eq!(mpu.multipart_upload_id, "mpu_1");
    let parts = client
        .presign_multipart_parts(
            "ast_2",
            &PresignMultipartPartsRequest {
                tenant_id: "t1".into(),
                part_numbers: vec![1],
                ttl_seconds: None,
            },
        )
        .await
        .expect("parts");
    assert_eq!(parts.parts.len(), 1);
    let _ = client
        .complete_multipart_upload(
            "ast_2",
            &CompleteMultipartUploadRequest {
                tenant_id: "t1".into(),
                parts: vec![CompletedPart {
                    part_number: 1,
                    etag: "\"e1\"".into(),
                }],
            },
            Some("idem-5"),
        )
        .await
        .expect("complete mpu");
    let _ = client
        .abort_multipart_upload("ast_2", Some("t1"), Some("idem-6"))
        .await
        .expect("abort");
    let _ = client
        .list_assets(&ListCdnAssetsFilter::default())
        .await
        .expect("list assets");
    let got_asset = client
        .get_asset("ast_1", Some("t1"))
        .await
        .expect("get_asset");
    assert_eq!(got_asset.asset_id, "ast_1");
    assert!(got_asset.fallback_cdn_urls.is_empty());

    let gc = client
        .gc_abandoned_uploads(Some("t1"), Some(50))
        .await
        .expect("gc_abandoned_uploads");
    assert_eq!(gc.deleted, 2);
    assert_eq!(gc.asset_ids.len(), 2);

    let del = client
        .delete_asset(
            "ast_1",
            &DeleteCdnAssetRequest {
                tenant_id: "t1".into(),
                hard_delete: Some(true),
                purge_cdn: false,
                reason: "cleanup old asset".into(),
            },
            Some("idem-7"),
        )
        .await
        .expect("delete asset");
    assert!(del.object_deleted);
    client
        .delete_profile(
            "p1",
            &DeleteCdnProfileRequest {
                tenant_id: "t1".into(),
                reason: "retire old profile".into(),
            },
            Some("idem-8"),
        )
        .await
        .expect("delete profile");

    // Verify signed CDN URL (including percent-decoded kid and path matching!)
    let secret = "edge-hmac-secret";
    let exp: i64 = 1_900_000_000;
    let key = "private/a/t1/a1/video_hls/ab/abc-seg01.ts";
    let canonical = format!("t1|a1|{key}|{exp}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(canonical.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let signed_url = format!("https://cdn.example.com/{key}?exp={exp}&kid=k1%2Fv2+prod&sig={sig}");

    let verified =
        verify_signed_cdn_url(&signed_url, "t1", "a1", key, secret, exp - 10).expect("valid");
    assert_eq!(verified.key_id, "k1/v2 prod");
    assert_eq!(verified.expires_at_unix, exp);

    assert_eq!(
        verify_signed_cdn_url(&signed_url, "t1", "a1", key, secret, exp + 1),
        Err(SignedCdnUrlError::Expired)
    );
    assert_eq!(
        verify_signed_cdn_url(&signed_url, "t1", "a2", key, secret, exp - 10),
        Err(SignedCdnUrlError::InvalidSignature)
    );
    let wrong_path_url = format!(
        "https://cdn.example.com/private/a/t1/a1/video_hls/ab/other.ts?exp={exp}&kid=k1&sig={sig}"
    );
    assert_eq!(
        verify_signed_cdn_url(&wrong_path_url, "t1", "a1", key, secret, exp - 10),
        Err(SignedCdnUrlError::InvalidSignature)
    );
}
