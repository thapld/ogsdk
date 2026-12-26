import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { CdnAdminClient, verifySignedCdnUrl } from "../src/index.ts";

describe("CdnAdminClient and verifySignedCdnUrl (v2.1.0)", () => {
  it("supports full profile & asset lifecycle with custom request signing", async () => {
    const calls: Array<{ method: string; url: string; headers: Record<string, string>; body?: string }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const headers = Object.fromEntries(new Headers(init?.headers).entries());
      const body = typeof init?.body === "string" ? init.body : undefined;
      calls.push({ method, url, headers, body });

      if (method === "GET" && url.includes("/profiles")) {
        return new Response(JSON.stringify({ items: [{ profile_id: "r2-main", tenant_id: "studio-a" }] }), { status: 200 });
      }
      if (method === "PUT" && url.includes("/profiles/r2-main")) {
        return new Response(JSON.stringify({ profile_id: "r2-main", tenant_id: "studio-a", is_default_write: true }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/presign-upload")) {
        return new Response(JSON.stringify({
          asset_id: "ast_1",
          storage_profile_id: "r2-main",
          bucket: "assets",
          object_key: "public/a/studio-a/app1/art/ab/abc-hero.webp",
          method: "PUT",
          upload_url: "https://origin.example.com/assets/public/a/studio-a/app1/art/ab/abc-hero.webp?sig=1",
          required_headers: { "Content-Type": "image/webp" },
          cdn_url: "https://cdn.example.com/public/a/studio-a/app1/art/ab/abc-hero.webp",
          fallback_cdn_urls: ["https://cdn-fb.example.com/public/a/studio-a/app1/art/ab/abc-hero.webp"],
          expires_at: "2026-12-26T13:00:00Z",
        }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/ast_1/complete")) {
        return new Response(JSON.stringify({ asset_id: "ast_1", status: "ACTIVE" }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/multipart/init")) {
        return new Response(JSON.stringify({ asset_id: "ast_2", multipart_upload_id: "mpu_1" }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/multipart/ast_2/parts")) {
        return new Response(JSON.stringify({ asset_id: "ast_2", multipart_upload_id: "mpu_1", parts: [{ part_number: 1, method: "PUT", upload_url: "https://origin.example.com/part1", expires_at: "2026-12-26T13:00:00Z" }] }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/multipart/ast_2/complete")) {
        return new Response(JSON.stringify({ asset_id: "ast_2", status: "ACTIVE" }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/assets/multipart/ast_2/abort")) {
        return new Response(JSON.stringify({ asset_id: "ast_2", status: "DELETED" }), { status: 200 });
      }
      if (method === "GET" && url.includes("/assets")) {
        return new Response(JSON.stringify({ items: [{ asset_id: "ast_1", status: "ACTIVE" }] }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/assets/ast_1")) {
        return new Response(JSON.stringify({ asset_id: "ast_1", status: "DELETED", object_deleted: true, purge_triggered: true }), { status: 200 });
      }
      if (method === "DELETE" && url.includes("/profiles/r2-main")) {
        return new Response(JSON.stringify({ deleted: true, profile_id: "r2-main" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const client = new CdnAdminClient({
      baseUrl: "https://admin.example.com/v1/cdn",
      fetchImpl: mockFetch,
      signRequest: (ctx) => ({
        Authorization: `Bearer signed:${ctx.method}:${ctx.path}`,
      }),
    });

    const profiles = await client.listProfiles({ tenant_id: "studio-a" });
    assert.equal(profiles.length, 1);

    await client.upsertProfile("r2-main", {
      tenant_id: "studio-a",
      provider: "CLOUDFLARE_R2",
      origin_endpoint: "https://r2.example.com",
      bucket: "assets",
      cdn_base_url: "https://cdn.example.com",
      is_default_write: true,
      reason: "Configure studio bucket",
    }, { idempotencyKey: "idemp-upsert-1" });

    const presigned = await client.presignUpload({
      tenant_id: "studio-a",
      app_id: "app1",
      asset_kind: "ART",
      visibility: "PUBLIC_CACHEABLE",
      sha256: "a".repeat(64),
      size_bytes: 128,
      mime_type: "image/webp",
      original_filename: "hero.webp",
    });
    assert.equal(presigned.asset_id, "ast_1");

    const completed = await client.completeUpload("ast_1", "studio-a");
    assert.equal(completed.status, "ACTIVE");

    const mpu = await client.initMultipartUpload({
      tenant_id: "studio-a",
      app_id: "app1",
      asset_kind: "VIDEO_HLS",
      visibility: "PRIVATE_PROTECTED",
      sha256: "b".repeat(64),
      size_bytes: 10_485_760,
      mime_type: "video/mp2t",
      original_filename: "seg01.ts",
    });
    assert.equal(mpu.multipart_upload_id, "mpu_1");
    const parts = await client.presignMultipartParts("ast_2", { tenant_id: "studio-a", part_numbers: [1] });
    assert.equal(parts.parts.length, 1);
    await client.completeMultipartUpload("ast_2", { tenant_id: "studio-a", parts: [{ part_number: 1, etag: "\"e1\"" }] });
    await client.abortMultipartUpload("ast_2", "studio-a");

    const listed = await client.listAssets({ tenant_id: "studio-a", app_id: "app1", asset_kind: "ART" });
    assert.equal(listed.items.length, 1);

    const del = await client.deleteAsset("ast_1", { tenant_id: "studio-a", hard_delete: true, purge_cdn: true, reason: "cleanup old asset" });
    assert.equal(del.purge_triggered, true);

    await client.deleteProfile("r2-main", { tenant_id: "studio-a", reason: "retire old profile" });

    assert.ok(calls.some((c) => c.headers["idempotency-key"] === "idemp-upsert-1"));
    assert.ok(calls.every((c) => c.headers["authorization"]?.startsWith("Bearer signed:")));
  });

  it("verifies Edge HMAC-SHA256 signed CDN URLs in constant time and rejects tampered/expired URLs", () => {
    const secret = "edge-signing-secret-v1";
    const exp = 1_900_000_000;
    const key = "private/a/studio-a/app1/video_hls/ab/abc-seg01.ts";
    const canonical = `studio-a|app1|${key}|${exp}`;
    const sig = createHmac("sha256", secret).update(canonical, "utf8").digest("base64url");
    const signedUrl = `https://cdn.example.com/${key}?exp=${exp}&kid=k1&sig=${sig}`;

    const ok = verifySignedCdnUrl({
      signedUrl,
      tenantId: "studio-a",
      appId: "app1",
      objectKey: key,
      signingSecret: secret,
      nowUnixSeconds: exp - 10,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.keyId, "k1");

    const expired = verifySignedCdnUrl({
      signedUrl,
      tenantId: "studio-a",
      appId: "app1",
      objectKey: key,
      signingSecret: secret,
      nowUnixSeconds: exp + 1,
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.reason, "EXPIRED");

    const wrongApp = verifySignedCdnUrl({
      signedUrl,
      tenantId: "studio-a",
      appId: "app-other",
      objectKey: key,
      signingSecret: secret,
      nowUnixSeconds: exp - 10,
    });
    assert.equal(wrongApp.valid, false);
    assert.equal(wrongApp.reason, "INVALID_SIGNATURE");

    const wrongPath = verifySignedCdnUrl({
      signedUrl: signedUrl.replace("abc-seg01.ts", "other-seg.ts"),
      tenantId: "studio-a",
      appId: "app1",
      objectKey: key,
      signingSecret: secret,
      nowUnixSeconds: exp - 10,
    });
    assert.equal(wrongPath.valid, false);
    assert.equal(wrongPath.reason, "INVALID_SIGNATURE");
  });
});
