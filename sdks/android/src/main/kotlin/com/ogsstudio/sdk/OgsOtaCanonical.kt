package com.ogsstudio.sdk

import java.io.File
import java.io.FileInputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

data class OgsSemVer(
    val major: BigInteger,
    val minor: BigInteger,
    val patch: BigInteger,
    val prerelease: List<String>
) : Comparable<OgsSemVer> {
    override fun compareTo(other: OgsSemVer): Int {
        major.compareTo(other.major).let { if (it != 0) return it }
        minor.compareTo(other.minor).let { if (it != 0) return it }
        patch.compareTo(other.patch).let { if (it != 0) return it }
        if (prerelease.isEmpty() && other.prerelease.isEmpty()) return 0
        if (prerelease.isEmpty()) return 1
        if (other.prerelease.isEmpty()) return -1
        val maxLen = maxOf(prerelease.size, other.prerelease.size)
        for (i in 0 until maxLen) {
            if (i >= prerelease.size) return -1
            if (i >= other.prerelease.size) return 1
            val a = prerelease[i]
            val b = other.prerelease[i]
            if (a == b) continue
            val numA = isAllAsciiDigits(a)
            val numB = isAllAsciiDigits(b)
            return when {
                numA && numB -> BigInteger(a).compareTo(BigInteger(b))
                numA -> -1
                numB -> 1
                else -> a.compareTo(b)
            }
        }
        return 0
    }

    companion object {
        private fun isAllAsciiDigits(s: String): Boolean {
            if (s.isEmpty()) return false
            for (i in s.indices) {
                val c = s[i]
                if (c < '0' || c > '9') return false
            }
            return true
        }
    }
}

/**
 * Pure-Kotlin RFC 8032 Ed25519 verifier, SHA-256 canary bucketing, overflow-safe SemVer 2.0.0,
 * and canonical OTA v1 + v2 signing payload builder.
 * Zero external crypto libraries and API 24+ compatible (never uses BigInteger.TWO or java.time).
 */
object OgsOtaCanonical {
    const val EMPTY_FILES_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    @JvmField
    val STORE_SAFE_BUNDLE_TYPES: List<String> = listOf(
        "WEB_BUNDLE_ZIP",
        "UNITY_ADDRESSABLES",
        "COCOS_MANIFEST",
        "RN_JS_BUNDLE",
        "ASSET_PACK_ZIP"
    )

    private val TWO: BigInteger = BigInteger.valueOf(2L)
    private val MAX_UINT64: BigInteger = BigInteger("18446744073709551615")
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger(
        "37095705934669439343138083508754565189542113879843219016388785533085940283555"
    )
    private val D2: BigInteger = D.shiftLeft(1).mod(P)
    private val SQRT_M1: BigInteger = BigInteger(
        "19681161376707505956807079304988542015446066515923890162744021073123829784752"
    )
    private val P_MINUS_5_DIV_8: BigInteger = P.subtract(BigInteger.valueOf(5)).shiftRight(3)
    private val BX: BigInteger = BigInteger(
        "15112221349535400772501151409588531511454012693041857206046113283949847762202"
    )
    private val BY: BigInteger = BigInteger(
        "46316835694926478169428394003475163141307993866256225615783033603165251855960"
    )

    private data class ExtPoint(
        val x: BigInteger,
        val y: BigInteger,
        val z: BigInteger,
        val t: BigInteger
    )

    private val IDENTITY = ExtPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
    private val BASE_POINT = ExtPoint(BX, BY, BigInteger.ONE, BX.multiply(BY).mod(P))

    private val SEMVER_CORE_REGEX = Regex("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$")
    private val PRERELEASE_IDENT_REGEX = Regex("^[0-9A-Za-z-]+$")
    private val SHA256_LOWER_HEX_REGEX = Regex("^[0-9a-f]{64}$")

    private val BASE64_LOOKUP = IntArray(128) { -1 }.apply {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for (i in alphabet.indices) {
            this[alphabet[i].code] = i
        }
    }

    @JvmStatic
    fun validateCanonicalComponent(name: String, value: String) {
        if (value.isEmpty()) {
            throw OgsValidationException("Canonical OTA component '$name' must not be empty.")
        }
        if (value.trim() != value) {
            throw OgsValidationException("Canonical OTA component '$name' must not have leading/trailing whitespace.")
        }
        for (i in value.indices) {
            val c = value[i].code
            if (value[i] == '|' || c < 0x20 || c == 0x7F) {
                throw OgsValidationException("Canonical OTA component '$name' contains forbidden delimiter or control char.")
            }
        }
    }

    @JvmStatic
    @JvmOverloads
    fun buildCanonicalString(
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        version: String,
        minNativeVersion: String,
        sha256: String,
        sizeBytes: Long,
        gameSlug: String? = null
    ): String {
        validateCanonicalComponent("tenant_id", tenantId)
        validateCanonicalComponent("app_id", appId)
        validateCanonicalComponent("platform", platform)
        validateCanonicalComponent("channel", channel)
        validateCanonicalComponent("bundle_type", bundleType)
        parseSemver(version)
        parseSemver(minNativeVersion)
        if (!SHA256_LOWER_HEX_REGEX.matches(sha256)) {
            throw OgsValidationException("Invalid canonical v1 sha256 '$sha256'.")
        }
        if (sizeBytes < 1L) {
            throw OgsValidationException("Invalid canonical v1 size_bytes '$sizeBytes'.")
        }
        val slug = gameSlug?.trim().orEmpty()
        if (slug.isNotEmpty()) {
            validateCanonicalComponent("game_slug", slug)
            return listOf(
                "v1g",
                slug,
                tenantId,
                appId,
                platform,
                channel,
                bundleType,
                version,
                minNativeVersion,
                sha256,
                sizeBytes.toString()
            ).joinToString("|")
        }
        return listOf(
            "v1",
            tenantId,
            appId,
            platform,
            channel,
            bundleType,
            version,
            minNativeVersion,
            sha256,
            sizeBytes.toString()
        ).joinToString("|")
    }

    @JvmStatic
    fun computeFilesSha256(files: List<OgsOtaDeltaFile>): String {
        if (files.isEmpty()) return EMPTY_FILES_SHA256
        val sorted = files.sortedWith(Comparator { a, b ->
            compareUtf8BytesUnsigned(
                a.path.toByteArray(StandardCharsets.UTF_8),
                b.path.toByteArray(StandardCharsets.UTF_8)
            )
        })
        val sb = StringBuilder()
        for (f in sorted) {
            if (f.path.isEmpty() ||
                f.path.indexOf('\u0000') >= 0 ||
                f.path.indexOf('\n') >= 0 ||
                f.path.indexOf('\r') >= 0
            ) {
                throw OgsValidationException("Invalid delta file path for canonical hashing: '${f.path}'.")
            }
            if (!SHA256_LOWER_HEX_REGEX.matches(f.sha256)) {
                throw OgsValidationException("Invalid delta file sha256 for '${f.path}'.")
            }
            if (f.sizeBytes < 1L) {
                throw OgsValidationException("Invalid delta file size_bytes for '${f.path}'.")
            }
            sb.append(f.path)
            sb.append('\u0000')
            sb.append(f.sha256)
            sb.append('\u0000')
            sb.append(f.sizeBytes)
            sb.append('\n')
        }
        return sha256Hex(sb.toString())
    }

    @JvmStatic
    @JvmOverloads
    fun buildCanonicalStringV2(
        tenantId: String,
        appId: String,
        platform: String,
        channel: String,
        bundleType: String,
        version: String,
        minNativeVersion: String,
        sha256: String,
        sizeBytes: Long,
        forceStoreUpdate: Boolean,
        storeUrl: String,
        files: List<OgsOtaDeltaFile> = emptyList(),
        pointerVersion: Long = 0L,
        filesSha256Override: String? = null,
        gameSlug: String? = null
    ): String {
        validateCanonicalComponent("tenant_id", tenantId)
        validateCanonicalComponent("app_id", appId)
        validateCanonicalComponent("platform", platform)
        validateCanonicalComponent("channel", channel)
        validateCanonicalComponent("bundle_type", bundleType)
        parseSemver(version)
        parseSemver(minNativeVersion)
        if (storeUrl.isNotEmpty()) {
            validateCanonicalComponent("store_url", storeUrl)
        }
        if (pointerVersion < 0L) {
            throw OgsValidationException("pointer_version must be >= 0.")
        }

        val filesHash: String
        if (forceStoreUpdate) {
            if (sha256.isNotEmpty()) {
                throw OgsValidationException("sha256 must be empty when force_store_update is true.")
            }
            if (sizeBytes != 0L) {
                throw OgsValidationException("size_bytes must be 0 when force_store_update is true.")
            }
            if (files.isNotEmpty()) {
                throw OgsValidationException("files must be empty when force_store_update is true.")
            }
            if (!filesSha256Override.isNullOrEmpty() && filesSha256Override != EMPTY_FILES_SHA256) {
                throw OgsValidationException("files_sha256 must be EMPTY_FILES_SHA256 when force_store_update is true.")
            }
            filesHash = EMPTY_FILES_SHA256
        } else {
            if (!SHA256_LOWER_HEX_REGEX.matches(sha256)) {
                throw OgsValidationException("Invalid canonical v2 sha256 '$sha256'.")
            }
            if (sizeBytes < 1L) {
                throw OgsValidationException("Invalid canonical v2 size_bytes '$sizeBytes'.")
            }
            filesHash = if (!filesSha256Override.isNullOrEmpty()) {
                if (!SHA256_LOWER_HEX_REGEX.matches(filesSha256Override)) {
                    throw OgsValidationException("Invalid files_sha256 '$filesSha256Override'.")
                }
                filesSha256Override
            } else {
                computeFilesSha256(files)
            }
        }

        val slug = gameSlug?.trim().orEmpty()
        if (slug.isNotEmpty()) {
            validateCanonicalComponent("game_slug", slug)
            return listOf(
                "v2g",
                slug,
                tenantId,
                appId,
                platform,
                channel,
                bundleType,
                version,
                minNativeVersion,
                sha256,
                sizeBytes.toString(),
                if (forceStoreUpdate) "true" else "false",
                storeUrl,
                filesHash,
                pointerVersion.toString()
            ).joinToString("|")
        }

        return listOf(
            "v2",
            tenantId,
            appId,
            platform,
            channel,
            bundleType,
            version,
            minNativeVersion,
            sha256,
            sizeBytes.toString(),
            if (forceStoreUpdate) "true" else "false",
            storeUrl,
            filesHash,
            pointerVersion.toString()
        ).joinToString("|")
    }

    @JvmStatic
    fun sha256Bytes(input: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(input)

    @JvmStatic
    fun sha256Hex(input: ByteArray): String =
        sha256Bytes(input).joinToString("") { "%02x".format(it) }

    @JvmStatic
    fun sha256Hex(input: String): String =
        sha256Hex(input.toByteArray(StandardCharsets.UTF_8))

    @JvmStatic
    fun sha256FileHex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(8192)
        FileInputStream(file).use { fis ->
            while (true) {
                val read = fis.read(buf)
                if (read < 0) break
                if (read > 0) {
                    digest.update(buf, 0, read)
                }
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    @JvmStatic
    fun computeCanaryBucket(
        tenantId: String,
        appId: String,
        channel: String,
        bundleType: String,
        version: String,
        subject: String
    ): Int {
        val hashInput = listOf(
            "v1",
            tenantId,
            appId,
            channel,
            bundleType,
            version,
            subject
        ).joinToString("|")
        val digest = sha256Bytes(hashInput.toByteArray(StandardCharsets.UTF_8))
        val uint32Be: Long = ((digest[0].toLong() and 0xFF) shl 24) or
            ((digest[1].toLong() and 0xFF) shl 16) or
            ((digest[2].toLong() and 0xFF) shl 8) or
            (digest[3].toLong() and 0xFF)
        return (uint32Be % 100L).toInt()
    }

    @JvmStatic
    fun isCanaryEligible(
        tenantId: String,
        appId: String,
        channel: String,
        bundleType: String,
        version: String,
        subject: String,
        rolloutPercent: Int
    ): Boolean {
        if (rolloutPercent <= 0) return false
        if (rolloutPercent >= 100) return true
        return computeCanaryBucket(tenantId, appId, channel, bundleType, version, subject) < rolloutPercent
    }

    /**
     * Overflow-safe strict SemVer 2.0.0 parser matching contracts/test-vectors/semver-and-zip-security.json.
     * Never throws raw NumberFormatException; always throws OgsValidationException on malformed/overflowing input.
     */
    @JvmStatic
    fun parseSemver(raw: String): OgsSemVer {
        if (raw.isEmpty()) {
            throw OgsValidationException("Invalid SemVer string: empty.")
        }
        val hyphenIdx = raw.indexOf('-')
        val core = if (hyphenIdx >= 0) raw.substring(0, hyphenIdx) else raw
        val match = SEMVER_CORE_REGEX.matchEntire(core)
            ?: throw OgsValidationException("Invalid SemVer string '$raw'.")

        val major = parseBoundedUint64(match.groupValues[1], "major", raw)
        val minor = parseBoundedUint64(match.groupValues[2], "minor", raw)
        val patch = parseBoundedUint64(match.groupValues[3], "patch", raw)

        val prerelease: List<String> = if (hyphenIdx >= 0) {
            val pre = raw.substring(hyphenIdx + 1)
            if (pre.isEmpty()) {
                throw OgsValidationException("Empty SemVer prerelease in '$raw'.")
            }
            val parts = pre.split('.')
            for (part in parts) {
                if (part.isEmpty() || !PRERELEASE_IDENT_REGEX.matches(part)) {
                    throw OgsValidationException("Invalid SemVer prerelease identifier '$part' in '$raw'.")
                }
                if (isAllAsciiDigits(part) && part.length > 1 && part[0] == '0') {
                    throw OgsValidationException("Leading zero in numeric SemVer prerelease '$part' in '$raw'.")
                }
            }
            parts
        } else {
            emptyList()
        }
        return OgsSemVer(major = major, minor = minor, patch = patch, prerelease = prerelease)
    }

    @JvmStatic
    fun compareSemver(a: String, b: String): Int = parseSemver(a).compareTo(parseSemver(b))

    @JvmStatic
    fun verifyEd25519Signature(
        publicKeyB64: String,
        canonicalString: String,
        signatureB64: String
    ): Boolean {
        return try {
            val pubKey = decodeBase64(publicKeyB64)
            val sig = decodeBase64(signatureB64)
            verifyEd25519(pubKey, canonicalString.toByteArray(StandardCharsets.UTF_8), sig)
        } catch (_: Exception) {
            false
        }
    }

    @JvmStatic
    fun verifyEd25519(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false

        val pointA = decodePoint(publicKey) ?: return false
        if (isSmallOrderPoint(pointA)) return false
        val rBytes = signature.copyOfRange(0, 32)
        val sBytes = signature.copyOfRange(32, 64)
        val pointR = decodePoint(rBytes) ?: return false
        if (isSmallOrderPoint(pointR)) return false

        val s = leBytesToBigInt(sBytes)
        if (s >= L) return false

        val sha512 = MessageDigest.getInstance("SHA-512")
        sha512.update(rBytes)
        sha512.update(publicKey)
        sha512.update(message)
        val h = leBytesToBigInt(sha512.digest()).mod(L)

        val left = scalarMul(BASE_POINT, s)
        val right = pointAdd(pointR, scalarMul(pointA, h))
        return pointEquals(left, right)
    }

    private fun parseBoundedUint64(digits: String, field: String, raw: String): BigInteger {
        if (digits.length > 20) {
            throw OgsValidationException("SemVer $field component overflows uint64 in '$raw'.")
        }
        val parsed = try {
            BigInteger(digits)
        } catch (_: NumberFormatException) {
            throw OgsValidationException("Invalid SemVer $field component in '$raw'.")
        }
        if (parsed.signum() < 0 || parsed > MAX_UINT64) {
            throw OgsValidationException("SemVer $field component overflows uint64 in '$raw'.")
        }
        return parsed
    }

    private fun isAllAsciiDigits(s: String): Boolean {
        if (s.isEmpty()) return false
        for (i in s.indices) {
            val c = s[i]
            if (c < '0' || c > '9') return false
        }
        return true
    }

    private fun compareUtf8BytesUnsigned(a: ByteArray, b: ByteArray): Int {
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val ua = a[i].toInt() and 0xFF
            val ub = b[i].toInt() and 0xFF
            if (ua != ub) return ua - ub
        }
        return a.size - b.size
    }

    internal fun decodeBase64(input: String): ByteArray {
        val clean = input.replace("\\s+".toRegex(), "")
        if (clean.isEmpty()) return ByteArray(0)
        if (clean.length % 4 != 0) throw IllegalArgumentException("Invalid base64 length")
        val pad = when {
            clean.endsWith("==") -> 2
            clean.endsWith("=") -> 1
            else -> 0
        }
        val outLen = (clean.length / 4) * 3 - pad
        val out = ByteArray(outLen)
        var outIdx = 0
        var i = 0
        while (i < clean.length) {
            val isLast = i + 4 == clean.length
            val c0 = base64Val(clean[i], false)
            val c1 = base64Val(clean[i + 1], false)
            val c2 = base64Val(clean[i + 2], isLast)
            val c3 = base64Val(clean[i + 3], isLast)
            if (c2 == -2 && c3 != -2) throw IllegalArgumentException("Invalid base64 padding")
            val n = (c0 shl 18) or (c1 shl 12) or ((if (c2 < 0) 0 else c2) shl 6) or (if (c3 < 0) 0 else c3)
            out[outIdx++] = ((n ushr 16) and 0xFF).toByte()
            if (c2 >= 0 && outIdx < outLen) out[outIdx++] = ((n ushr 8) and 0xFF).toByte()
            if (c3 >= 0 && outIdx < outLen) out[outIdx++] = (n and 0xFF).toByte()
            i += 4
        }
        return out
    }

    private fun base64Val(ch: Char, allowPad: Boolean): Int {
        if (ch == '=' && allowPad) return -2
        val code = ch.code
        if (code >= 128) throw IllegalArgumentException("Invalid base64 char")
        val v = BASE64_LOOKUP[code]
        if (v < 0) throw IllegalArgumentException("Invalid base64 char")
        return v
    }

    private fun leBytesToBigInt(bytes: ByteArray): BigInteger {
        val reversed = ByteArray(bytes.size)
        for (i in bytes.indices) {
            reversed[bytes.size - 1 - i] = bytes[i]
        }
        return BigInteger(1, reversed)
    }

    private fun decodePoint(bytes: ByteArray): ExtPoint? {
        if (bytes.size != 32) return null
        val sign = (bytes[31].toInt() and 0x80) != 0
        val copy = bytes.copyOf()
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        val y = leBytesToBigInt(copy)
        if (y >= P) return null

        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)

        val v3 = v.multiply(v).mod(P).multiply(v).mod(P)
        val v7 = v3.multiply(v3).mod(P).multiply(v).mod(P)
        val uv7 = u.multiply(v7).mod(P)
        var x = u.multiply(v3).mod(P).multiply(uv7.modPow(P_MINUS_5_DIV_8, P)).mod(P)

        val vx2 = v.multiply(x.multiply(x).mod(P)).mod(P)
        if (vx2 != u) {
            if (vx2 == u.negate().mod(P)) {
                x = x.multiply(SQRT_M1).mod(P)
            } else {
                return null
            }
        }
        if (x == BigInteger.ZERO && sign) return null
        if (x.testBit(0) != sign) {
            x = x.negate().mod(P)
        }
        return ExtPoint(x, y, BigInteger.ONE, x.multiply(y).mod(P))
    }

    private fun pointAdd(p1: ExtPoint, p2: ExtPoint): ExtPoint {
        val a = p1.y.subtract(p1.x).multiply(p2.y.subtract(p2.x)).mod(P)
        val b = p1.y.add(p1.x).multiply(p2.y.add(p2.x)).mod(P)
        val c = D2.multiply(p1.t).mod(P).multiply(p2.t).mod(P)
        val d = TWO.multiply(p1.z).mod(P).multiply(p2.z).mod(P)
        val e = b.subtract(a).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = b.add(a).mod(P)
        return ExtPoint(
            x = e.multiply(f).mod(P),
            y = g.multiply(h).mod(P),
            z = f.multiply(g).mod(P),
            t = e.multiply(h).mod(P)
        )
    }

    private fun scalarMul(point: ExtPoint, scalar: BigInteger): ExtPoint {
        var result = IDENTITY
        var addend = point
        var k = scalar
        while (k > BigInteger.ZERO) {
            if (k.testBit(0)) {
                result = pointAdd(result, addend)
            }
            addend = pointAdd(addend, addend)
            k = k.shiftRight(1)
        }
        return result
    }

    private fun pointEquals(p1: ExtPoint, p2: ExtPoint): Boolean {
        val eqX = p1.x.multiply(p2.z).subtract(p2.x.multiply(p1.z)).mod(P) == BigInteger.ZERO
        val eqY = p1.y.multiply(p2.z).subtract(p2.y.multiply(p1.z)).mod(P) == BigInteger.ZERO
        return eqX && eqY
    }

    /**
     * Returns true if point lies in the small-order torsion subgroup E[8] (order 1, 2, 4, or 8),
     * checked via 3 doublings (8 * P == IDENTITY).
     */
    private fun isSmallOrderPoint(point: ExtPoint): Boolean {
        val p2 = pointAdd(point, point)
        val p4 = pointAdd(p2, p2)
        val p8 = pointAdd(p4, p4)
        return pointEquals(p8, IDENTITY)
    }
}
