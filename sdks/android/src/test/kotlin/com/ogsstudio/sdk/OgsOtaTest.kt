package com.ogsstudio.sdk

import android.content.SharedPreferences
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Shared OGS OTA contract & runtime tests for Android Kotlin SDK.
 * Verifies 100% parity with contracts/test-vectors/ota-ed25519-canonical.json (v1 + v2),
 * X-OGS-App-Key enforcement, crash-surviving 2-boot watchdog, file-streaming resumable downloads,
 * Content-Range/If-Range/size-cap guards, Central Directory ZIP security, and non-blocking telemetry.
 */
class OgsOtaTest {
    private fun loadOtaVectors(): JSONObject {
        val candidates = listOf(
            File("../../contracts/test-vectors/ota-ed25519-canonical.json"),
            File("contracts/test-vectors/ota-ed25519-canonical.json")
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate contracts/test-vectors/ota-ed25519-canonical.json")
        return JSONObject(file.readText(StandardCharsets.UTF_8))
    }

    private fun buildValidZip(entries: Map<String, ByteArray>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, content) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(content)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    /**
     * Builds a raw uncompressed ZIP archive allowing explicit Central Directory customization
     * (e.g. duplicate entries or Unix symlink externalFileAttributes 0120777 << 16).
     */
    private fun buildCustomZip(
        entries: List<Triple<String, ByteArray, Int?>> // (name, content, unixModeOverride)
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val cd = ByteArrayOutputStream()
        var entryCount = 0

        for ((name, content, unixMode) in entries) {
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            val crc = CRC32().apply { update(content) }.value
            val localOffset = out.size()

            // Local file header
            val lfh = ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x04034b50)
                putShort(20) // version needed
                putShort(0) // flags
                putShort(0) // store (uncompressed)
                putShort(0)
                putShort(0)
                putInt(crc.toInt())
                putInt(content.size)
                putInt(content.size)
                putShort(nameBytes.size.toShort())
                putShort(0)
            }.array()
            out.write(lfh)
            out.write(nameBytes)
            out.write(content)

            val versionMadeBy = if (unixMode != null) (3 shl 8) or 20 else 20
            val externalAttrs = if (unixMode != null) (unixMode shl 16) else 0

            val cdh = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x02014b50)
                putShort(versionMadeBy.toShort())
                putShort(20)
                putShort(0)
                putShort(0)
                putShort(0)
                putShort(0)
                putInt(crc.toInt())
                putInt(content.size)
                putInt(content.size)
                putShort(nameBytes.size.toShort())
                putShort(0)
                putShort(0)
                putShort(0)
                putShort(0)
                putInt(externalAttrs)
                putInt(localOffset)
            }.array()
            cd.write(cdh)
            cd.write(nameBytes)
            entryCount += 1
        }

        val cdOffset = out.size()
        val cdBytes = cd.toByteArray()
        out.write(cdBytes)

        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x06054b50)
            putShort(0)
            putShort(0)
            putShort(entryCount.toShort())
            putShort(entryCount.toShort())
            putInt(cdBytes.size)
            putInt(cdOffset)
            putShort(0)
        }.array()
        out.write(eocd)
        return out.toByteArray()
    }

    private val storeSafeBridge = object : OgsBillingBridge {
        override fun allowedStoreProviders(): List<String> = listOf("GOOGLE_IAP")
        override fun buildProfile(): String = "STORE_SAFE"
    }

    @Test
    fun ed25519GoldenSignatureV1AndV2AndTamperVectors() {
        val vectors = loadOtaVectors()
        val pubKeyV1 = vectors.getJSONObject("test_signing_key").getString("public_key_b64")
        val pubKeyV2 = vectors.getJSONObject("test_signing_key_v2").getString("public_key_b64")

        val sigArr = vectors.getJSONArray("signature_vectors")
        for (i in 0 until sigArr.length()) {
            val v = sigArr.getJSONObject(i)
            val canonical = OgsOtaCanonical.buildCanonicalString(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes")
            )
            assertEquals(v.getString("expected_canonical_string"), canonical)
            assertTrue(
                "Expected valid Ed25519 v1 signature for ${v.getString("name")}",
                OgsOtaCanonical.verifyEd25519Signature(pubKeyV1, canonical, v.getString("expected_ed25519_sig_b64"))
            )
        }

        val tamperArr = vectors.getJSONArray("tamper_vectors")
        for (i in 0 until tamperArr.length()) {
            val t = tamperArr.getJSONObject(i)
            assertFalse(
                "Expected tamper v1 rejection for ${t.getString("name")}",
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyV1,
                    t.getString("tampered_canonical_string"),
                    t.getString("ed25519_sig_b64")
                )
            )
        }

        // Canonical v2 vectors (force_store_update, files_sha256, platform=all, rollback pointer_version)
        val sigV2Arr = vectors.getJSONArray("signature_v2_vectors")
        for (i in 0 until sigV2Arr.length()) {
            val v = sigV2Arr.getJSONObject(i)
            val filesList = mutableListOf<OgsOtaDeltaFile>()
            val filesJson = v.getJSONArray("files")
            for (j in 0 until filesJson.length()) {
                val f = filesJson.getJSONObject(j)
                filesList += OgsOtaDeltaFile(
                    path = f.getString("path"),
                    sha256 = f.getString("sha256"),
                    sizeBytes = f.getLong("size_bytes")
                )
            }
            assertEquals(
                "files_sha256 mismatch for ${v.getString("name")}",
                v.getString("expected_files_sha256"),
                OgsOtaCanonical.computeFilesSha256(filesList)
            )
            val canonicalV2 = OgsOtaCanonical.buildCanonicalStringV2(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                platform = v.getString("platform"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                minNativeVersion = v.getString("min_native_version"),
                sha256 = v.getString("sha256"),
                sizeBytes = v.getLong("size_bytes"),
                forceStoreUpdate = v.getBoolean("force_store_update"),
                storeUrl = v.getString("store_url"),
                files = filesList,
                pointerVersion = v.getLong("pointer_version")
            )
            assertEquals(v.getString("expected_canonical_string"), canonicalV2)
            assertTrue(
                "Expected valid Ed25519 v2 signature for ${v.getString("name")}",
                OgsOtaCanonical.verifyEd25519Signature(pubKeyV2, canonicalV2, v.getString("expected_ed25519_sig_b64"))
            )
        }

        val tamperV2Arr = vectors.getJSONArray("tamper_v2_vectors")
        for (i in 0 until tamperV2Arr.length()) {
            val t = tamperV2Arr.getJSONObject(i)
            assertFalse(
                "Expected tamper v2 rejection for ${t.getString("name")}",
                OgsOtaCanonical.verifyEd25519Signature(
                    pubKeyV2,
                    t.getString("tampered_canonical_string"),
                    t.getString("ed25519_sig_b64")
                )
            )
        }

        // Small-order torsion public keys & R=(0,1), S=0 MUST fail
        val msgBytes = sigArr.getJSONObject(0).getString("expected_canonical_string").toByteArray(StandardCharsets.UTF_8)
        val forgedIdentityRSig = ByteArray(64).apply { this[0] = 1 }
        val allZeroPub = ByteArray(32)
        val identityPub = ByteArray(32).apply { this[0] = 1 }
        val order2Pub = ByteArray(32) { 0xFF.toByte() }.apply {
            this[0] = 0xEC.toByte()
            this[31] = 0x7F.toByte()
        }
        assertFalse(OgsOtaCanonical.verifyEd25519(allZeroPub, msgBytes, forgedIdentityRSig))
        assertFalse(OgsOtaCanonical.verifyEd25519(allZeroPub, msgBytes, ByteArray(64)))
        assertFalse(OgsOtaCanonical.verifyEd25519(identityPub, msgBytes, forgedIdentityRSig))
        assertFalse(OgsOtaCanonical.verifyEd25519(order2Pub, msgBytes, forgedIdentityRSig))
    }

    @Test
    fun canaryHashVectors() {
        val vectors = loadOtaVectors()
        val arr = vectors.getJSONArray("canary_hash_vectors")
        for (i in 0 until arr.length()) {
            val v = arr.getJSONObject(i)
            assertEquals(
                v.getString("expected_sha256_hex"),
                OgsOtaCanonical.sha256Hex(v.getString("expected_hash_input"))
            )
            val bucket = OgsOtaCanonical.computeCanaryBucket(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                subject = v.getString("subject")
            )
            assertEquals(v.getInt("expected_bucket"), bucket)
            val eligible = OgsOtaCanonical.isCanaryEligible(
                tenantId = v.getString("tenant_id"),
                appId = v.getString("app_id"),
                channel = v.getString("channel"),
                bundleType = v.getString("bundle_type"),
                version = v.getString("version"),
                subject = v.getString("subject"),
                rolloutPercent = v.getInt("rollout_percent")
            )
            assertEquals(v.getBoolean("expected_eligible"), eligible)
        }
    }

    @Test
    fun canonicalOtaCheckSendsAppKeyAndSupportsLegacyMobileV2AllPlatform() {
        val vectors = loadOtaVectors()
        val keyV2 = vectors.getJSONObject("test_signing_key_v2")
        val compatV2Key = vectors.keys().asSequence().first { it.endsWith("_ogs_compat_v2_all_platform_fixture") }
        val compatV2Fixture = vectors.getJSONObject(compatV2Key)
        val compatV2Body = compatV2Fixture.getJSONObject("expected_200_body").toString()
        val sigV2Arr = vectors.getJSONArray("signature_v2_vectors")
        var compatVec: JSONObject? = null
        for (i in 0 until sigV2Arr.length()) {
            val v = sigV2Arr.getJSONObject(i)
            if (v.getString("platform") == "all" && v.getString("bundle_type") == "WEB_BUNDLE_ZIP") {
                compatVec = v
                break
            }
        }
        assertNotNull(compatVec)
        val cTenant = compatVec!!.getString("tenant_id")
        val cApp = compatVec.getString("app_id")

        var capturedAppKey: String? = null
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/ota/telemetry") ->
                    OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
                request.url.contains("/v1/ota/manifest") -> {
                    capturedAppKey = request.headers["X-OGS-App-Key"]
                    OgsHttpResponse(204, mapOf("Cache-Control" to "no-store"), "")
                }
                request.url.contains("/api/v1/mobile/ota/manifest") ->
                    OgsHttpResponse(200, mapOf("Cache-Control" to "no-store"), compatV2Body)
                else -> OgsHttpResponse(404, emptyMap(), "")
            }
        }

        // Missing appKey MUST fail on canonical /v1/ota/manifest
        val noKeySdk = OgsSdk(
            config = OgsConfig(appId = cApp, tenantId = cTenant, appKey = "", version = "0.1.0"),
            billingBridge = storeSafeBridge,
            transport = transport
        )
        assertThrows(OgsValidationException::class.java) {
            noKeySdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
            )
        }

        val sdk = OgsSdk(
            config = OgsConfig(
                appId = cApp,
                tenantId = cTenant,
                appKey = "ogs_app_key_valid_01",
                version = "0.1.0",
                otaPublicKeys = mapOf(keyV2.getString("key_id") to keyV2.getString("public_key_b64"))
            ),
            billingBridge = storeSafeBridge,
            transport = transport
        )

        val canonicalRes = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
        )
        assertTrue(canonicalRes is OgsOtaCheckResult.UpToDate)
        assertEquals("ogs_app_key_valid_01", capturedAppKey)

        // Legacy mobile compat v2 with signedPlatform="all" requested on platform="ios" MUST verify!
        val compatRes = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(
                platform = "ios",
                channel = "prod",
                bundleType = "WEB_BUNDLE_ZIP",
                nativeVersion = "0.1.0",
                bundleVersion = "0.1.0",
                compatLegacyMobile = true
            )
        )
        assertTrue(compatRes is OgsOtaCheckResult.UpdateAvailable)
        val avail = compatRes as OgsOtaCheckResult.UpdateAvailable
        assertTrue(avail.signatureVerified)
        assertEquals("all", avail.manifest.signedPlatform)
        assertEquals(4L, avail.manifest.pointerVersion)
        assertEquals(2, avail.manifest.signatureVersion)
    }

    @Test
    fun fileStreamingResumableDownloadContentRangeIfRangeAndSizeCap() {
        val zipPayload = buildValidZip(mapOf("assets/i18n/vi.json" to """{"hello":"xin chao"}""".toByteArray()))
        val sha = OgsOtaCanonical.sha256Hex(zipPayload)
        val split = zipPayload.size / 2
        val part1 = zipPayload.copyOfRange(0, split)
        val part2 = zipPayload.copyOfRange(split, zipPayload.size)

        val telemetryEvents = CopyOnWriteArrayList<String>()
        val directExec = Executor { it.run() }
        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/ota/telemetry") -> {
                    telemetryEvents += JSONObject(request.body ?: "{}").optString("event", "")
                    OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
                }
                else -> OgsHttpResponse(404, emptyMap(), "")
            }
        }

        val attempts = AtomicInteger(0)
        var capturedIfRange: String? = null
        val streamingTransport = object : OgsBinaryHttpTransport {
            override fun getBytes(url: String, headers: Map<String, String>): OgsBinaryHttpResponse {
                throw UnsupportedOperationException("Should use streaming openStream")
            }

            override fun openStream(url: String, headers: Map<String, String>): OgsStreamingHttpResponse {
                val n = attempts.incrementAndGet()
                return when (n) {
                    1 -> {
                        // Mid-stream network drop after delivering part1 (keeps .part + ETag!)
                        val flakyStream = object : InputStream() {
                            private var idx = 0
                            override fun read(): Int {
                                if (idx < part1.size) return part1[idx++].toInt() and 0xFF
                                throw IOException("simulated mid-stream connection reset")
                            }

                            override fun read(b: ByteArray, off: Int, len: Int): Int {
                                if (idx < part1.size) {
                                    val copy = minOf(len, part1.size - idx)
                                    System.arraycopy(part1, idx, b, off, copy)
                                    idx += copy
                                    return copy
                                }
                                throw IOException("simulated mid-stream connection reset")
                            }
                        }
                        OgsStreamingHttpResponse(
                            statusCode = 200,
                            headers = mapOf("ETag" to "\"bundle-etag-v2\"", "Accept-Ranges" to "bytes"),
                            stream = flakyStream
                        )
                    }
                    else -> {
                        assertEquals("bytes=$split-", headers["Range"])
                        capturedIfRange = headers["If-Range"]
                        OgsStreamingHttpResponse(
                            statusCode = 206,
                            headers = mapOf(
                                "Accept-Ranges" to "bytes",
                                "ETag" to "\"bundle-etag-v2\"",
                                "Content-Range" to "bytes $split-${zipPayload.size - 1}/${zipPayload.size}"
                            ),
                            stream = ByteArrayInputStream(part2)
                        )
                    }
                }
            }
        }

        val http = OgsHttpClient("https://api.ogs.example.com", "ogs_app_key_valid_01", httpTransport, OgsInMemorySessionStore())
        val cfg = OgsConfig(appId = "demo_app", tenantId = "tnt_demo", appKey = "ogs_app_key_valid_01", version = "1.0.0")
        val ota = OgsOtaClient(
            config = cfg,
            billingBridge = storeSafeBridge,
            http = http,
            binaryTransport = streamingTransport,
            telemetryExecutor = directExec,
            retrySleepFn = { }
        )

        val manifest = OgsOtaManifest(
            releaseId = "rel_stream_1",
            tenantId = "tnt_demo",
            appId = "demo_app",
            platform = "android",
            channel = "staging",
            bundleType = "WEB_BUNDLE_ZIP",
            buildProfile = "STORE_SAFE",
            version = "2.0.0",
            minNativeVersion = "1.0.0",
            url = "https://cdn.ogs.example.com/ota/demo-2.0.0.zip",
            sha256 = sha,
            sizeBytes = zipPayload.size.toLong(),
            rolloutPercent = 100,
            mandatory = false,
            forceStoreUpdate = false,
            storeUrl = "",
            publishedAt = "2026-12-23T09:00:00Z"
        )

        val tempDir = File(System.getProperty("java.io.tmpdir"), "ogs_stream_test_${System.nanoTime()}").apply { mkdirs() }
        try {
            val dest = File(tempDir, "bundle.zip")
            // Pre-seed oversized corrupt .part -> must auto-reset!
            val part = File(tempDir, "bundle.zip.part")
            part.writeBytes(ByteArray(zipPayload.size + 100))

            val res = ota.downloadBundleToFile(manifest, dest, maxRetries = 3)
            assertEquals("\"bundle-etag-v2\"", capturedIfRange)
            assertArrayEquals(zipPayload, res.file.readBytes())
            assertFalse(part.exists())
            assertTrue("DOWNLOAD_STARTED" in telemetryEvents)
            assertTrue("DOWNLOAD_COMPLETED" in telemetryEvents)
            assertTrue("VERIFIED" in telemetryEvents)

            // Oversized server response (> manifest.sizeBytes) MUST abort immediately with OTA_SIZE_EXCEEDED
            val oversizedTransport = object : OgsBinaryHttpTransport {
                override fun getBytes(url: String, headers: Map<String, String>) =
                    OgsBinaryHttpResponse(200, emptyMap(), zipPayload + ByteArray(64))
            }
            val otaOversized = OgsOtaClient(
                config = cfg,
                billingBridge = storeSafeBridge,
                http = http,
                binaryTransport = oversizedTransport,
                telemetryExecutor = directExec,
                retrySleepFn = { }
            )
            val ex = assertThrows(OgsOtaVerificationException::class.java) {
                otaOversized.downloadBundleToFile(manifest, File(tempDir, "oversized.zip"))
            }
            assertEquals("OTA_SIZE_EXCEEDED", ex.code)

            // Bad Content-Range start MUST fail with OTA_CONTENT_RANGE_MISMATCH
            val badRangeDest = File(tempDir, "badrange.zip")
            File(tempDir, "badrange.zip.part").writeBytes(part1)
            val badRangeTransport = object : OgsBinaryHttpTransport {
                override fun getBytes(url: String, headers: Map<String, String>) =
                    OgsBinaryHttpResponse(
                        206,
                        mapOf("Content-Range" to "bytes 0-${zipPayload.size - 1}/${zipPayload.size}"),
                        part2
                    )
            }
            val otaBadRange = OgsOtaClient(
                config = cfg,
                billingBridge = storeSafeBridge,
                http = http,
                binaryTransport = badRangeTransport,
                telemetryExecutor = directExec,
                retrySleepFn = { }
            )
            val rangeEx = assertThrows(OgsOtaVerificationException::class.java) {
                otaBadRange.downloadBundleToFile(manifest, badRangeDest)
            }
            assertEquals("OTA_CONTENT_RANGE_MISMATCH", rangeEx.code)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun crashSurvivingTwoBootWatchdogAndMarkReadyFalseAfterRollback() {
        val persistentStore = OgsInMemoryOtaStateStore()
        val telemetryEvents = CopyOnWriteArrayList<String>()
        val directExec = Executor { it.run() }

        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse =
                if (request.url.contains("/v1/ota/telemetry")) {
                    telemetryEvents += JSONObject(request.body ?: "{}").optString("event", "")
                    OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
                } else {
                    OgsHttpResponse(404, emptyMap(), "")
                }
        }
        val http = OgsHttpClient("https://api.ogs.example.com", "ogs_app_key_valid_01", httpTransport, OgsInMemorySessionStore())
        val cfg = OgsConfig(
            appId = "demo_app",
            tenantId = "tnt_demo",
            appKey = "ogs_app_key_valid_01",
            version = "1.0.0",
            initialBundleVersion = "1.0.0",
            otaWatchdogTimeoutMs = 5_000L,
            otaStateStore = persistentStore
        )

        val zipPayload = buildValidZip(mapOf("index.html" to "<html>ok</html>".toByteArray()))
        val manifest = OgsOtaManifest(
            releaseId = "rel_v2",
            tenantId = "tnt_demo",
            appId = "demo_app",
            platform = "android",
            channel = "staging",
            bundleType = "WEB_BUNDLE_ZIP",
            buildProfile = "STORE_SAFE",
            version = "2.0.0",
            minNativeVersion = "1.0.0",
            url = "https://cdn.ogs.example.com/ota/demo-2.0.0.zip",
            sha256 = OgsOtaCanonical.sha256Hex(zipPayload),
            sizeBytes = zipPayload.size.toLong(),
            rolloutPercent = 100,
            mandatory = false,
            forceStoreUpdate = false,
            storeUrl = "",
            publishedAt = "2026-12-23T09:00:00Z"
        )

        // Session 0: applyUpdate persists pending marker (bootAttempts=0) BEFORE applyFn runs
        val ota0 = OgsOtaClient(cfg, storeSafeBridge, http, telemetryExecutor = directExec)
        var markerVisibleInsideApply = false
        val applied = ota0.applyUpdate(manifest, zipPayload, { _, _ ->
            val rawMarker = persistentStore.get("ogs_ota_pending_boot")
            assertNotNull("Pending marker MUST be persisted BEFORE applyFn runs", rawMarker)
            val parsed = JSONObject(rawMarker!!)
            assertEquals(0, parsed.getInt("boot_attempts"))
            assertEquals("rel_v2", parsed.getString("pending_release_id"))
            markerVisibleInsideApply = true
        })
        assertTrue(applied is OgsOtaApplyResult.Applied)
        assertTrue(markerVisibleInsideApply)

        // Cold Start 1 (bootAttempts == 0): bumps boot_attempts=1 & re-arms 10s watchdog without immediate rollback
        val otaBoot1 = OgsOtaClient(cfg, storeSafeBridge, http, telemetryExecutor = directExec)
        assertNull(otaBoot1.lastBootRecoveryEvent)
        assertEquals(OgsOtaWatchdogState.AWAITING_READY, otaBoot1.watchdog.state)
        assertEquals("2.0.0", otaBoot1.watchdog.activeVersion)
        assertEquals(1, JSONObject(persistentStore.get("ogs_ota_pending_boot")!!).getInt("boot_attempts"))

        // Simulated crash before markReady() -> Cold Start 2 (bootAttempts == 1): auto-rollback + telemetry!
        var bootRollbackEvent: OgsOtaRollbackEvent? = null
        val otaBoot2 = OgsOtaClient(
            config = cfg,
            billingBridge = storeSafeBridge,
            http = http,
            telemetryExecutor = directExec,
            onBootRollback = { bootRollbackEvent = it }
        )
        assertNotNull(otaBoot2.lastBootRecoveryEvent)
        assertNotNull(bootRollbackEvent)
        val rollback = bootRollbackEvent!!
        assertEquals("2.0.0", rollback.fromVersion)
        assertEquals("1.0.0", rollback.toVersion)
        assertEquals("boot_crash_unconfirmed", rollback.reason)
        assertEquals("1.0.0", otaBoot2.watchdog.activeVersion)
        assertEquals(OgsOtaWatchdogState.ROLLED_BACK, otaBoot2.watchdog.state)
        assertNull(persistentStore.get("ogs_ota_pending_boot"))
        assertTrue("ROLLBACK_TRIGGERED" in telemetryEvents)

        // markReady() MUST return confirmed=false after rollback!
        val readyAfterRollback = otaBoot2.markReady()
        assertFalse(readyAfterRollback.confirmed)
        assertFalse(otaBoot2.markReadyConfirmed())
        assertEquals(OgsOtaWatchdogState.ROLLED_BACK, otaBoot2.watchdog.state)
    }

    @Test
    fun applyUpdateEnforcesRealZipValidationAndReverifiesSignatures() {
        val directExec = Executor { it.run() }
        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest) = OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
        }
        val http = OgsHttpClient("https://api.ogs.example.com", "ogs_app_key_valid_01", httpTransport, OgsInMemorySessionStore())
        val cfg = OgsConfig(
            appId = "demo_app",
            tenantId = "tnt_demo",
            appKey = "ogs_app_key_valid_01",
            version = "1.0.0",
            otaMaxZipInflatedBytes = 2048L
        )
        val ota = OgsOtaClient(cfg, storeSafeBridge, http, telemetryExecutor = directExec)

        fun stagingManifestFor(
            bytes: ByteArray,
            bundleType: String = "ASSET_PACK_ZIP",
            files: List<OgsOtaDeltaFile> = emptyList(),
            channel: String = "staging"
        ) = OgsOtaManifest(
            releaseId = "rel_zip_sec",
            tenantId = "tnt_demo",
            appId = "demo_app",
            platform = "android",
            channel = channel,
            bundleType = bundleType,
            buildProfile = "STORE_SAFE",
            version = "1.1.0",
            minNativeVersion = "1.0.0",
            url = "https://cdn.ogs.example.com/ota/pack.zip",
            sha256 = OgsOtaCanonical.sha256Hex(bytes),
            sizeBytes = bytes.size.toLong(),
            rolloutPercent = 100,
            mandatory = false,
            forceStoreUpdate = false,
            storeUrl = "",
            files = files,
            publishedAt = "2026-12-23T09:00:00Z"
        )

        // 1. Unix symlink entry blocked in applyUpdate
        val symlinkZip = buildCustomZip(
            listOf(Triple("assets/link.json", "target".toByteArray(), 0b1010_0001_1111_1111)) // 0120777 (S_IFLNK)
        )
        assertThrows(OgsPolicyException::class.java) {
            ota.applyUpdate(stagingManifestFor(symlinkZip), symlinkZip, { _, _ -> })
        }

        // 2. Duplicate entry blocked in applyUpdate
        val dupZip = buildCustomZip(
            listOf(
                Triple("assets/i18n/vi.json", "{}".toByteArray(), null),
                Triple("assets/i18n/vi.json", """{"tampered":true}""".toByteArray(), null)
            )
        )
        assertThrows(OgsPolicyException::class.java) {
            ota.applyUpdate(stagingManifestFor(dupZip), dupZip, { _, _ -> })
        }

        // 3. Undeclared entry not in manifest.files[] blocked
        val file1 = """{"a":1}""".toByteArray()
        val undeclaredZip = buildValidZip(
            mapOf(
                "assets/i18n/vi.json" to file1,
                "assets/sneaky.json" to "{}".toByteArray()
            )
        )
        val declaredFiles = listOf(
            OgsOtaDeltaFile("assets/i18n/vi.json", OgsOtaCanonical.sha256Hex(file1), file1.size.toLong())
        )
        assertThrows(OgsPolicyException::class.java) {
            ota.applyUpdate(stagingManifestFor(undeclaredZip, files = declaredFiles), undeclaredZip, { _, _ -> })
        }

        // 4. Zip bomb exceeding otaMaxZipInflatedBytes (2048 bytes) blocked
        val hugeZeroes = ByteArray(16_384)
        val zipBomb = buildValidZip(mapOf("assets/bomb.json" to hugeZeroes))
        assertThrows(OgsPolicyException::class.java) {
            ota.applyUpdate(stagingManifestFor(zipBomb), zipBomb, { _, _ -> })
        }

        // 5. Re-verify prod signature directly in applyUpdate (unsigned prod manifest MUST fail!)
        val cleanZip = buildValidZip(mapOf("assets/i18n/vi.json" to file1))
        val unsignedProd = stagingManifestFor(cleanZip, files = declaredFiles, channel = "prod")
        assertThrows(OgsOtaVerificationException::class.java) {
            ota.applyUpdate(unsignedProd, cleanZip, { _, _ -> })
        }
    }

    @Test
    fun nonBlockingTelemetryDoesNotDelayApplyOrMarkReady() {
        val telemetryStarted = CountDownLatch(1)
        val releaseTelemetry = CountDownLatch(1)
        val slowTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse {
                telemetryStarted.countDown()
                releaseTelemetry.await(2, TimeUnit.SECONDS)
                return OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
            }
        }
        val http = OgsHttpClient("https://api.ogs.example.com", "ogs_app_key_valid_01", slowTransport, OgsInMemorySessionStore())
        val cfg = OgsConfig(
            appId = "demo_app",
            tenantId = "tnt_demo",
            appKey = "ogs_app_key_valid_01",
            version = "1.0.0",
            otaWatchdogTimeoutMs = 5_000L
        )
        val ota = OgsOtaClient(cfg, storeSafeBridge, http)
        val cleanZip = buildValidZip(mapOf("index.html" to "ok".toByteArray()))
        val manifest = OgsOtaManifest(
            releaseId = "rel_fast",
            tenantId = "tnt_demo",
            appId = "demo_app",
            platform = "android",
            channel = "staging",
            bundleType = "WEB_BUNDLE_ZIP",
            buildProfile = "STORE_SAFE",
            version = "1.1.0",
            minNativeVersion = "1.0.0",
            url = "https://cdn.ogs.example.com/ota/fast.zip",
            sha256 = OgsOtaCanonical.sha256Hex(cleanZip),
            sizeBytes = cleanZip.size.toLong(),
            rolloutPercent = 100,
            mandatory = false,
            forceStoreUpdate = false,
            storeUrl = "",
            publishedAt = "2026-12-23T09:00:00Z"
        )

        val startMs = System.currentTimeMillis()
        val applied = ota.applyUpdate(manifest, cleanZip, { _, _ -> })
        val ready = ota.markReady()
        val elapsedMs = System.currentTimeMillis() - startMs

        assertTrue(applied is OgsOtaApplyResult.Applied)
        assertTrue(ready.confirmed)
        assertTrue("Telemetry must be non-blocking; apply+markReady took ${elapsedMs}ms", elapsedMs < 500L)
        assertTrue(telemetryStarted.await(1, TimeUnit.SECONDS))
        releaseTelemetry.countDown()
    }

    @Test
    fun forceStoreUpdateRealPayloadStoreSafeAllowlistAndReplayGuards() {
        val vectors = loadOtaVectors()
        val pubKeyB64 = vectors.getJSONObject("test_signing_key").getString("public_key_b64")
        val keyId = vectors.getJSONObject("test_signing_key").getString("key_id")
        val pubKeyV2B64 = vectors.getJSONObject("test_signing_key_v2").getString("public_key_b64")
        val keyIdV2 = vectors.getJSONObject("test_signing_key_v2").getString("key_id")
        val sigArr = vectors.getJSONArray("signature_vectors")
        var unityVec: JSONObject? = null
        for (i in 0 until sigArr.length()) {
            val v = sigArr.getJSONObject(i)
            if (v.getString("name") == "arcade_unity_addressables_prod") {
                unityVec = v
                break
            }
        }
        assertNotNull(unityVec)
        val uVec = unityVec!!

        val sigV2Arr = vectors.getJSONArray("signature_v2_vectors")
        var forceV2Vec: JSONObject? = null
        var rollbackV5Vec: JSONObject? = null
        var olderV1Vec: JSONObject? = null
        for (i in 0 until sigV2Arr.length()) {
            val v = sigV2Arr.getJSONObject(i)
            when {
                v.optBoolean("force_store_update", false) && v.getString("bundle_type") == "WEB_BUNDLE_ZIP" -> forceV2Vec = v
                v.getString("name") == "rollback_pointer_version_monotonic_v2" -> rollbackV5Vec = v
                v.getString("bundle_type") == "WEB_BUNDLE_ZIP" && !v.optBoolean("force_store_update", false) && v.getLong("pointer_version") == 1L -> olderV1Vec = v
            }
        }
        assertNotNull(forceV2Vec)
        assertNotNull(rollbackV5Vec)
        assertNotNull(olderV1Vec)
        val fV2 = forceV2Vec!!
        val rbV5 = rollbackV5Vec!!
        val oldV1 = olderV1Vec!!
        val fTenant = fV2.getString("tenant_id")
        val fApp = fV2.getString("app_id")
        val fStoreUrl = fV2.getString("store_url")
        val ptrKeyProd = "ogs_ota_ptr_${fTenant}_${fApp}_prod_WEB_BUNDLE_ZIP"
        val ptrKeyStaging = "ogs_ota_ptr_${fTenant}_${fApp}_staging_WEB_BUNDLE_ZIP"

        var mode = "force_store_canonical"
        val httpTransport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/ota/telemetry") ->
                    OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
                mode == "force_store_canonical" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_force_1","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${fV2.getString("version")}","min_native_version":"${fV2.getString("min_native_version")}","rollout_percent":0,"mandatory":true,"force_store_update":true,"store_url":"$fStoreUrl","signature_version":2,"pointer_version":${fV2.getLong("pointer_version")},"ed25519_sig_v2_b64":"${fV2.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"$keyIdV2","published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "force_store_unsigned_prod" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_force_unsigned","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"0.2.0","min_native_version":"0.2.0","rollout_percent":0,"mandatory":true,"force_store_update":true,"store_url":"$fStoreUrl","pointer_version":99,"published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "force_store_market_staging" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_force_2","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"staging","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"0.2.0","min_native_version":"0.2.0","rollout_percent":0,"mandatory":true,"force_store_update":true,"store_url":"market://details?id=$fApp","pointer_version":6,"published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "force_store_evil_host" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_force_evil","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"0.2.0","min_native_version":"0.2.0","rollout_percent":0,"mandatory":true,"force_store_update":true,"store_url":"https://evil.example/app.apk","pointer_version":7,"published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "v2_ptr5" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_rb_5","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${rbV5.getString("version")}","min_native_version":"${rbV5.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/rb5.zip","sha256":"${rbV5.getString("sha256")}","size_bytes":${rbV5.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":${rbV5.getLong("pointer_version")},"ed25519_sig_v2_b64":"${rbV5.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"$keyIdV2","published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "stale_pointer_replay" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_old","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${oldV1.getString("version")}","min_native_version":"${oldV1.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/old1.zip","sha256":"${oldV1.getString("sha256")}","size_bytes":${oldV1.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":${oldV1.getLong("pointer_version")},"ed25519_sig_v2_b64":"${oldV1.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"$keyIdV2","published_at":"2026-12-23T09:00:00Z"}"""
                    )
                mode == "force_store_compat" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"version":"${fV2.getString("version")}","channel":"prod","minNativeVersion":"${fV2.getString("min_native_version")}","mandatory":true,"forceStoreUpdate":true,"storeUrl":"$fStoreUrl","releaseNotesVi":"Cap nhat Store","signedPlatform":"android","signatureVersion":2,"pointerVersion":${fV2.getLong("pointer_version")},"ed25519SigV2B64":"${fV2.getString("expected_ed25519_sig_b64")}","ed25519KeyId":"$keyIdV2","publishedAt":"2026-12-23T09:00:00.000Z"}"""
                    )
                mode == "downgrade_staging" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_down","tenant_id":"$fTenant","app_id":"$fApp","platform":"android","channel":"staging","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"0.2.0","min_native_version":"0.1.0","url":"https://cdn.ogs.example.com/ota/down.zip","sha256":"${uVec.getString("sha256")}","size_bytes":1024,"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","published_at":"2026-12-23T09:00:00Z"}"""
                    )
                else ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_arcade","tenant_id":"${uVec.getString("tenant_id")}","app_id":"${uVec.getString("app_id")}","platform":"${uVec.getString("platform")}","channel":"${uVec.getString("channel")}","bundle_type":"${uVec.getString("bundle_type")}","build_profile":"STORE_SAFE","version":"${uVec.getString("version")}","min_native_version":"${uVec.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/arcade.json","sha256":"${uVec.getString("sha256")}","size_bytes":${uVec.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","ed25519_sig_b64":"${uVec.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"$keyId","published_at":"2026-12-23T09:00:00Z"}"""
                    )
            }
        }
        val stateStore = OgsInMemoryOtaStateStore()
        val sdk = OgsSdk(
            config = OgsConfig(
                appId = fApp,
                tenantId = fTenant,
                appKey = "ogs_demo_key_001",
                version = "0.1.0",
                otaPublicKeys = mapOf(keyId to pubKeyB64, keyIdV2 to pubKeyV2B64),
                otaStateStore = stateStore
            ),
            billingBridge = storeSafeBridge,
            transport = httpTransport
        )

        // Unsigned prod force_store_update MUST fail closed and NEVER persist pointer_version!
        mode = "force_store_unsigned_prod"
        val unsignedEx = assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
            )
        }
        assertEquals("OTA_ED25519_INVALID", unsignedEx.code)
        assertNull(stateStore.get(ptrKeyProd))

        // Official Play Store HTTPS URL with valid v2 signature allowed
        mode = "force_store_canonical"
        val resForce = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
        )
        assertTrue(resForce is OgsOtaCheckResult.ForceStoreUpdate)
        assertTrue((resForce as OgsOtaCheckResult.ForceStoreUpdate).signatureVerified)
        assertEquals(fStoreUrl, resForce.storeUrl)

        // Official market://details scheme allowed on staging (unsigned staging MUST NOT persist pointer_version)
        mode = "force_store_market_staging"
        val resMarket = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(platform = "android", channel = "staging", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
        )
        assertTrue(resMarket is OgsOtaCheckResult.ForceStoreUpdate)
        assertNull(stateStore.get(ptrKeyStaging))

        // Untrusted non-store host MUST be blocked under STORE_SAFE (isolated fresh state store so STORE_SAFE URL policy is tested directly)
        mode = "force_store_evil_host"
        val evilHostSdk = OgsSdk(
            config = OgsConfig(
                appId = fApp,
                tenantId = fTenant,
                appKey = "ogs_demo_key_001",
                version = "0.1.0",
                otaPublicKeys = mapOf(keyId to pubKeyB64, keyIdV2 to pubKeyV2B64),
                otaStateStore = OgsInMemoryOtaStateStore()
            ),
            billingBridge = storeSafeBridge,
            transport = httpTransport
        )
        assertThrows(OgsPolicyException::class.java) {
            evilHostSdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
            )
        }

        // Real Go/Rust legacy mobile signed v2 forceStoreUpdate payload decodes & verifies
        mode = "force_store_compat"
        val resCompatForce = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0", compatLegacyMobile = true)
        )
        assertTrue(resCompatForce is OgsOtaCheckResult.ForceStoreUpdate)
        assertTrue((resCompatForce as OgsOtaCheckResult.ForceStoreUpdate).signatureVerified)

        // Verified v2 pointer_version=5 accepted, then stale pointer_version=1 MUST be rejected as replay!
        mode = "v2_ptr5"
        val resV5 = sdk.ota.checkForUpdate(
            OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.1")
        )
        assertTrue(resV5 is OgsOtaCheckResult.UpdateAvailable)
        assertEquals("5", stateStore.get(ptrKeyProd))

        mode = "stale_pointer_replay"
        val replayEx = assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
            )
        }
        assertEquals("OTA_POINTER_REPLAY", replayEx.code)

        // Prod -> staging unsigned downgrade MUST fail
        mode = "downgrade_staging"
        assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0")
            )
        }

        // Cross-tenant / cross-app signed replay MUST fail
        mode = "cross_app_replay"
        assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(
                OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "2.3.0", bundleVersion = "0.1.0")
            )
        }
    }

    @Test
    fun round2BlocksV1DowngradeAfterV2AndUnsignedNonStoreForceStoreUpdate() {
        val vectors = loadOtaVectors()
        val keyV1 = vectors.getJSONObject("test_signing_key")
        val keyV2 = vectors.getJSONObject("test_signing_key_v2")
        val webV1 = vectors.getJSONArray("signature_vectors").getJSONObject(0)
        val sigV2Arr = vectors.getJSONArray("signature_v2_vectors")
        val v2Ptr1 = sigV2Arr.getJSONObject(0) // web_bundle_prod_v2 (ptr=1)
        val v2Ptr5 = sigV2Arr.getJSONObject(4) // rollback_pointer_version_monotonic_v2 (ptr=5)
        val tId = v2Ptr1.getString("tenant_id")
        val aId = v2Ptr1.getString("app_id")
        val ptrKey = "ogs_ota_ptr_${tId}_${aId}_prod_WEB_BUNDLE_ZIP"

        var mode = "v2_ptr1"
        val transport = object : OgsHttpTransport {
            override fun send(request: OgsHttpRequest): OgsHttpResponse = when {
                request.url.contains("/v1/ota/telemetry") ->
                    OgsHttpResponse(202, emptyMap(), """{"accepted":true}""")
                mode == "v2_ptr1" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_v2_1","tenant_id":"$tId","app_id":"$aId","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${v2Ptr1.getString("version")}","min_native_version":"${v2Ptr1.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/v1.zip","sha256":"${v2Ptr1.getString("sha256")}","size_bytes":${v2Ptr1.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":1,"ed25519_sig_v2_b64":"${v2Ptr1.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"${keyV2.getString("key_id")}","published_at":"2026-12-24T00:00:00Z"}"""
                    )
                mode == "v1_stripped_ptr" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_v1_strip","tenant_id":"$tId","app_id":"$aId","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${webV1.getString("version")}","min_native_version":"${webV1.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/v1.zip","sha256":"${webV1.getString("sha256")}","size_bytes":${webV1.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":1,"ed25519_sig_b64":"${webV1.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"${keyV1.getString("key_id")}","published_at":"2026-12-24T00:00:00Z"}"""
                    )
                mode == "v1_forged_max_ptr" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_v1_max","tenant_id":"$tId","app_id":"$aId","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${webV1.getString("version")}","min_native_version":"${webV1.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/v1.zip","sha256":"${webV1.getString("sha256")}","size_bytes":${webV1.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":1,"pointer_version":9223372036854775807,"ed25519_sig_b64":"${webV1.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"${keyV1.getString("key_id")}","published_at":"2026-12-24T00:00:00Z"}"""
                    )
                mode == "v2_ptr5" ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_v2_5","tenant_id":"$tId","app_id":"$aId","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"STORE_SAFE","version":"${v2Ptr5.getString("version")}","min_native_version":"${v2Ptr5.getString("min_native_version")}","url":"https://cdn.ogs.example.com/ota/v5.zip","sha256":"${v2Ptr5.getString("sha256")}","size_bytes":${v2Ptr5.getLong("size_bytes")},"rollout_percent":100,"mandatory":false,"force_store_update":false,"store_url":"","signature_version":2,"pointer_version":5,"ed25519_sig_v2_b64":"${v2Ptr5.getString("expected_ed25519_sig_b64")}","ed25519_key_id":"${keyV2.getString("key_id")}","published_at":"2026-12-24T00:00:00Z"}"""
                    )
                else ->
                    OgsHttpResponse(
                        200,
                        mapOf("Cache-Control" to "no-store"),
                        """{"release_id":"rel_evil_ns","tenant_id":"$tId","app_id":"$aId","platform":"android","channel":"prod","bundle_type":"WEB_BUNDLE_ZIP","build_profile":"WEB_PORTAL_MINIAPP","version":"0.2.0","min_native_version":"0.2.0","rollout_percent":100,"mandatory":true,"force_store_update":true,"store_url":"https://evil.example.net/x.apk","pointer_version":99,"published_at":"2026-12-24T00:00:00Z"}"""
                    )
            }
        }

        val stateStore = OgsInMemoryOtaStateStore()
        val sdk = OgsSdk(
            config = OgsConfig(
                appId = aId,
                tenantId = tId,
                appKey = "ogs_demo_key_001",
                version = "0.1.0",
                otaPublicKeys = mapOf(
                    keyV1.getString("key_id") to keyV1.getString("public_key_b64"),
                    keyV2.getString("key_id") to keyV2.getString("public_key_b64")
                ),
                otaStateStore = stateStore
            ),
            billingBridge = storeSafeBridge,
            transport = transport
        )

        // 1. Accept genuine v2 ptr=1
        mode = "v2_ptr1"
        val r1 = sdk.ota.checkForUpdate(OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0"))
        assertTrue(r1 is OgsOtaCheckResult.UpdateAvailable)
        assertEquals("1", stateStore.get(ptrKey))

        // 2. Reject v1-only stripped pointer_version
        mode = "v1_stripped_ptr"
        val ex1 = assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.1"))
        }
        assertEquals("OTA_V1_DOWNGRADE_FORBIDDEN", ex1.code)

        // 3. Reject v1-only forged Long.MAX_VALUE pointer_version (must NOT poison storage!)
        mode = "v1_forged_max_ptr"
        val ex2 = assertThrows(OgsOtaVerificationException::class.java) {
            sdk.ota.checkForUpdate(OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.1"))
        }
        assertEquals("OTA_V1_DOWNGRADE_FORBIDDEN", ex2.code)
        assertEquals("1", stateStore.get(ptrKey))

        // 4. Genuine v2 ptr=5 still succeeds cleanly!
        mode = "v2_ptr5"
        val r5 = sdk.ota.checkForUpdate(OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.1"))
        assertTrue(r5 is OgsOtaCheckResult.UpdateAvailable)
        assertEquals("5", stateStore.get(ptrKey))

        // 5. WEB_PORTAL_MINIAPP unsigned prod force_store_update with evil.example.net/x.apk MUST reject!
        val wpBridge = object : OgsBillingBridge {
            override fun allowedStoreProviders(): List<String> = listOf("USDT")
            override fun buildProfile(): String = "WEB_PORTAL_MINIAPP"
        }
        val wpStore = OgsInMemoryOtaStateStore()
        val wpSdk = OgsSdk(
            config = OgsConfig(
                appId = aId,
                tenantId = tId,
                appKey = "ogs_demo_key_001",
                version = "0.1.0",
                otaPublicKeys = mapOf(keyV2.getString("key_id") to keyV2.getString("public_key_b64")),
                otaStateStore = wpStore
            ),
            billingBridge = wpBridge,
            transport = transport
        )
        mode = "evil_wp_force"
        val exWp = assertThrows(OgsOtaVerificationException::class.java) {
            wpSdk.ota.checkForUpdate(OgsOtaCheckRequest(platform = "android", channel = "prod", bundleType = "WEB_BUNDLE_ZIP", nativeVersion = "0.1.0", bundleVersion = "0.1.0"))
        }
        assertEquals("OTA_ED25519_INVALID", exWp.code)
        assertNull(wpStore.get(ptrKey))
    }

    @Test
    fun sharedPreferencesOtaStateStoreCommitsSynchronously() {
        val backing = HashMap<String, String>()
        var commitCount = 0
        val fakePrefs = object : SharedPreferences {
            override fun getAll(): MutableMap<String, *> = HashMap(backing)
            override fun getString(key: String?, defValue: String?): String? = backing[key] ?: defValue
            override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
            override fun getInt(key: String?, defValue: Int): Int = defValue
            override fun getLong(key: String?, defValue: Long): Long = defValue
            override fun getFloat(key: String?, defValue: Float): Float = defValue
            override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
            override fun contains(key: String?): Boolean = backing.containsKey(key)
            override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
            override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
            override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
                private val pendingPuts = HashMap<String, String>()
                private val pendingRemoves = HashSet<String>()
                override fun putString(key: String?, value: String?): SharedPreferences.Editor {
                    if (key != null && value != null) pendingPuts[key] = value
                    return this
                }
                override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = this
                override fun putInt(key: String?, value: Int): SharedPreferences.Editor = this
                override fun putLong(key: String?, value: Long): SharedPreferences.Editor = this
                override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = this
                override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = this
                override fun remove(key: String?): SharedPreferences.Editor {
                    if (key != null) pendingRemoves.add(key)
                    return this
                }
                override fun clear(): SharedPreferences.Editor {
                    backing.clear()
                    return this
                }
                override fun commit(): Boolean {
                    commitCount += 1
                    for (k in pendingRemoves) backing.remove(k)
                    backing.putAll(pendingPuts)
                    return true
                }
                override fun apply() {
                    throw AssertionError("SharedPreferencesOtaStateStore must use synchronous commit(), not async apply()")
                }
            }
        }

        val store = SharedPreferencesOtaStateStore(fakePrefs)
        store.put("ogs_ota_pending_boot", """{"boot_attempts":0}""")
        assertEquals("""{"boot_attempts":0}""", store.get("ogs_ota_pending_boot"))
        assertEquals(1, commitCount)
        store.remove("ogs_ota_pending_boot")
        assertNull(store.get("ogs_ota_pending_boot"))
        assertEquals(2, commitCount)
    }
}
