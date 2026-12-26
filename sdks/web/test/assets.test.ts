import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { OgsError } from "../src/core/errors.ts";
import { createStoreSafeClient } from "../src/profiles/store-safe/index.ts";
import { createWebPortalMiniAppClient } from "../src/profiles/web-portal-miniapp/index.ts";

describe("ogsdk.assets Multi-CDN failover, Range resume & fail-closed SHA-256 (v2.1.0)", () => {
  const payload = new TextEncoder().encode("ogs-multi-cdn-verified-asset-payload-v2.1.0");
  const expectedSha = createHash("sha256").update(payload).digest("hex");

  it("lists public assets, fails over across primary 503 -> corrupt fallback -> healthy fallback, and verifies SHA-256", async () => {
    const progressEvents: number[] = [];
    let rangeSeen = "";

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const hdrs = new Headers(init?.headers);

      if (url.includes("/v1/cdn/assets?")) {
        assert.equal(hdrs.get("x-ogs-tenant-id"), "studio-a");
        assert.equal(hdrs.get("x-ogs-app-key"), "ogs_live_store_safe_key");
        return new Response(JSON.stringify({
          items: [{
            asset_id: "ast_hero",
            asset_kind: "ART",
            visibility: "PUBLIC_CACHEABLE",
            sha256: expectedSha,
            size_bytes: payload.byteLength,
            mime_type: "image/webp",
            original_filename: "hero.webp",
            cdn_url: "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp",
            fallback_cdn_urls: [
              "https://cdn2-corrupt.example.com/public/a/studio-a/app1/art/ab/hero.webp",
              "https://cdn3-good.example.com/public/a/studio-a/app1/art/ab/hero.webp",
            ],
            cache_control: "public, max-age=31536000, immutable",
            created_at: "2026-12-26T00:00:00Z",
          }],
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (url.endsWith("/v1/cdn/assets/ast_hero/access")) {
        return new Response(JSON.stringify({
          asset_id: "ast_hero",
          asset_kind: "ART",
          visibility: "PUBLIC_CACHEABLE",
          sha256: expectedSha,
          size_bytes: payload.byteLength,
          mime_type: "image/webp",
          original_filename: "hero.webp",
          cdn_url: "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp",
          fallback_cdn_urls: [
            "https://cdn2-corrupt.example.com/public/a/studio-a/app1/art/ab/hero.webp",
            "https://cdn3-good.example.com/public/a/studio-a/app1/art/ab/hero.webp",
          ],
          cache_control: "public, max-age=31536000, immutable",
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (url.startsWith("https://cdn1.example.com/")) {
        return new Response("upstream error", { status: 503 });
      }
      if (url.startsWith("https://cdn2-corrupt.example.com/")) {
        return new Response(new TextEncoder().encode("tampered-bytes"), { status: 200 });
      }
      if (url.startsWith("https://cdn3-good.example.com/")) {
        rangeSeen = hdrs.get("range") ?? "";
        if (rangeSeen === "bytes=10-") {
          return new Response(payload.slice(10), {
            status: 206,
            headers: { "content-length": String(payload.byteLength - 10) },
          });
        }
        return new Response(payload, {
          status: 200,
          headers: { "content-length": String(payload.byteLength) },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const sdk = createStoreSafeClient({
      baseUrl: "https://api.example.com",
      tenantId: "studio-a",
      appId: "app1",
      appKey: "ogs_live_store_safe_key",
      version: "2.1.0",
      fetchImpl: mockFetch,
    });

    const list = await sdk.assets.listAssets({ kind: "ART", limit: 10 });
    assert.equal(list.items.length, 1);
    assert.equal(list.items[0].asset_id, "ast_hero");

    const dl = await sdk.assets.downloadAsset("ast_hero", {
      resumeBytes: payload.slice(0, 10),
      onProgress: (p) => { progressEvents.push(p.percent); },
    });
    assert.equal(dl.assetId, "ast_hero");
    assert.equal(dl.sha256, expectedSha);
    assert.equal(dl.resolvedUrl, "https://cdn3-good.example.com/public/a/studio-a/app1/art/ab/hero.webp");
    assert.equal(dl.attempts, 3);
    assert.equal(rangeSeen, "bytes=10-");
    assert.deepEqual(dl.bytes, payload);
    assert.ok(progressEvents.length > 0);
  });

  it("fails closed with CDN_SHA256_MISMATCH when every CDN serves corrupted bytes", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/v1/cdn/assets/ast_bad/access")) {
        return new Response(JSON.stringify({
          asset_id: "ast_bad",
          asset_kind: "RAW_BINARY",
          visibility: "PRIVATE_PROTECTED",
          sha256: expectedSha,
          size_bytes: payload.byteLength,
          mime_type: "application/octet-stream",
          original_filename: "bin.dat",
          cdn_url: "https://cdn1.example.com/private/a/studio-a/app1/raw_binary/ab/bin.dat?exp=1900000000&kid=k1&sig=abc",
          fallback_cdn_urls: [
            "https://cdn2.example.com/private/a/studio-a/app1/raw_binary/ab/bin.dat?exp=1900000000&kid=k1&sig=abc",
          ],
          cache_control: "private, no-store",
          expires_at: "2030-01-01T00:00:00Z",
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(new TextEncoder().encode("corrupted"), { status: 200 });
    };

    const sdk = createWebPortalMiniAppClient({
      baseUrl: "https://api.example.com",
      tenantId: "studio-a",
      appId: "app1",
      appKey: "ogs_live_web_portal_key",
      version: "2.1.0",
      fetchImpl: mockFetch,
    });

    await assert.rejects(
      () => sdk.assets.downloadAsset("ast_bad"),
      (err: unknown) => err instanceof OgsError && err.code === "CDN_SHA256_MISMATCH",
    );
  });

  it("retries once as a full fresh download on HTTP 416 or stale resumeBytes SHA-256 mismatch (Sev-3 #11)", async () => {
    for (const mode of ["416", "stale-prefix"] as const) {
      const seenRanges: Array<string | null> = [];
      const mockFetch: typeof fetch = async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        const hdrs = new Headers(init?.headers);
        if (url.endsWith("/v1/cdn/assets/ast_resume/access")) {
          return new Response(JSON.stringify({
            asset_id: "ast_resume",
            asset_kind: "ART",
            visibility: "PUBLIC_CACHEABLE",
            sha256: expectedSha,
            size_bytes: payload.byteLength,
            mime_type: "image/webp",
            original_filename: "hero.webp",
            metadata: { locale: "en", width: 1024 },
            cdn_url: "https://cdn1.example.com/public/a/studio-a/app1/art/ab/hero.webp",
            fallback_cdn_urls: [],
            cache_control: "public, max-age=31536000, immutable",
          }), { status: 200, headers: { "content-type": "application/json" } });
        }
        const range = hdrs.get("range");
        seenRanges.push(range);
        if (range) {
          if (mode === "416") {
            return new Response("range not satisfiable", { status: 416 });
          }
          return new Response(payload.slice(6), { status: 206 });
        }
        return new Response(payload, { status: 200 });
      };

      const sdk = createStoreSafeClient({
        baseUrl: "https://api.example.com",
        tenantId: "studio-a",
        appId: "app1",
        appKey: "ogs_live_store_safe_key",
        version: "2.1.0",
        fetchImpl: mockFetch,
      });

      const stalePrefix = new TextEncoder().encode("STALE!");
      const res = await sdk.assets.downloadAsset("ast_resume", { resumeBytes: stalePrefix });
      assert.deepEqual(res.bytes, payload);
      assert.equal(res.attempts, 2);
      assert.equal(seenRanges[0], "bytes=6-");
      assert.equal(seenRanges[1], null);
      assert.deepEqual(res.access.metadata, { locale: "en", width: 1024 });
    }
  });

  it("uses idle/inactivity timeout per streamed chunk so steady large downloads succeed (Sev-3 #12)", async () => {
    const chunk1 = payload.slice(0, 12);
    const chunk2 = payload.slice(12, 24);
    const chunk3 = payload.slice(24);
    const chunks = [chunk1, chunk2, chunk3];

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/v1/cdn/assets/ast_slow/access")) {
        return new Response(JSON.stringify({
          asset_id: "ast_slow",
          asset_kind: "ART",
          visibility: "PUBLIC_CACHEABLE",
          sha256: expectedSha,
          size_bytes: payload.byteLength,
          mime_type: "application/octet-stream",
          original_filename: "slow.bin",
          cdn_url: "https://cdn1.example.com/public/a/studio-a/app1/art/ab/slow.bin",
          fallback_cdn_urls: [],
          cache_control: "public, max-age=31536000, immutable",
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      let idx = 0;
      const stream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (idx >= chunks.length) {
            controller.close();
            return;
          }
          await new Promise((r) => setTimeout(r, 45));
          controller.enqueue(chunks[idx]);
          idx += 1;
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-length": String(payload.byteLength) },
      });
    };

    const sdk = createStoreSafeClient({
      baseUrl: "https://api.example.com",
      tenantId: "studio-a",
      appId: "app1",
      appKey: "ogs_live_store_safe_key",
      version: "2.1.0",
      fetchImpl: mockFetch,
    });

    // Total stream duration (~135ms) exceeds timeoutMs (90ms), but each inter-chunk gap (45ms) is below 90ms!
    const res = await sdk.assets.downloadAsset("ast_slow", { timeoutMs: 90 });
    assert.deepEqual(res.bytes, payload);
  });

  it("matches shared golden vector contracts/test-vectors/cdn-asset-access.json including metadata (Sev-2 #6)", async () => {
    const testDir = dirname(fileURLToPath(import.meta.url));
    const vecPath = resolve(testDir, "../../../contracts/test-vectors/cdn-asset-access.json");
    const vec = JSON.parse(readFileSync(vecPath, "utf8")) as {
      payload_utf8: string;
      public_asset_access: Record<string, unknown>;
      public_asset_list: Record<string, unknown>;
    };
    const goldenBytes = new TextEncoder().encode(vec.payload_utf8);

    const sdk = createStoreSafeClient({
      baseUrl: "https://api.example.com",
      tenantId: "studio-demo",
      appId: "app-demo",
      appKey: "ogs_live_store_safe_key",
      version: "2.1.0",
      fetchImpl: async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.endsWith("/v1/cdn/assets/ast_golden_cover_01/access")) {
          return new Response(JSON.stringify(vec.public_asset_access), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.includes("/v1/cdn/assets")) {
          return new Response(JSON.stringify(vec.public_asset_list), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(goldenBytes, { status: 200 });
      },
    });

    const listed = await sdk.assets.listAssets({ kind: "COVER" });
    assert.deepEqual(listed.items[0].metadata, {
      animated: true,
      height: 512,
      locale: "en",
      tag: "season-1",
      width: 1024,
    });
    const dl = await sdk.assets.downloadAsset("ast_golden_cover_01");
    assert.deepEqual(dl.access.metadata, {
      animated: true,
      height: 512,
      locale: "en",
      tag: "season-1",
      width: 1024,
    });
    assert.deepEqual(dl.bytes, goldenBytes);
  });
});
