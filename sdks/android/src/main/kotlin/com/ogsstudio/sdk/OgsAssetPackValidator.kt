package com.ogsstudio.sdk

import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream

/**
 * Fail-closed validator for OTA ZIP archives, ASSET_PACK_ZIP entries, and bundle URLs.
 * Enforces UTF-8 zip-slip & Unicode combining-mark checks, hardened executable denylist
 * (.so.<n>, trailing dot/space, .xcframework, .aar, .aab, .apks, .appex, .bundle, .dylib, .framework),
 * Central Directory symlink/duplicate inspection, declared files[] allowlist, and zip-bomb inflated cap.
 */
object OgsAssetPackValidator {
    const val DEFAULT_MAX_INFLATED_BYTES: Long = 256L * 1024L * 1024L
    const val DEFAULT_MAX_ENTRY_COUNT: Int = 10_000
    private const val MAX_PATH_UTF8_BYTES = 512

    private const val ZIP_EOCD_SIG = 0x06054b50
    private const val ZIP_CD_SIG = 0x02014b50
    private const val UNIX_HOST_OS = 3
    private const val UNIX_FILE_TYPE_MASK = 0xF000
    private const val UNIX_SYMLINK_TYPE = 0xA000
    private const val UNIX_CHAR_DEV_TYPE = 0x2000
    private const val UNIX_BLOCK_DEV_TYPE = 0x6000
    private const val UNIX_FIFO_TYPE = 0x1000

    private val FORBIDDEN_EXTENSIONS = setOf(
        "dex", "so", "dylib", "dll", "exe", "apk", "apks", "aar", "aab",
        "ipa", "odex", "vdex", "jar", "framework", "xcframework", "appex", "bundle"
    )
    private val VERSIONED_SO_REGEX = Regex("\\.so(\\.[0-9]+)+$")
    private val WINDOWS_DRIVE_REGEX = Regex("^[A-Za-z]:.*")

    private fun hasForbiddenExtension(segment: String): Boolean {
        val normalized = segment.lowercase(Locale.ROOT).trimEnd(' ', '\t', '.')
        if (normalized.isEmpty()) return false
        if (VERSIONED_SO_REGEX.containsMatchIn(normalized)) {
            return true
        }
        val dotIdx = normalized.lastIndexOf('.')
        if (dotIdx >= 0 && dotIdx < normalized.length - 1) {
            val ext = normalized.substring(dotIdx + 1)
            if (ext in FORBIDDEN_EXTENSIONS) {
                return true
            }
        }
        return false
    }

    private fun isUnicodeCombiningMark(codePoint: Int): Boolean {
        val type = Character.getType(codePoint)
        return type == Character.NON_SPACING_MARK.toInt() ||
            type == Character.COMBINING_SPACING_MARK.toInt() ||
            type == Character.ENCLOSING_MARK.toInt()
    }

    @JvmStatic
    @JvmOverloads
    fun validateEntryPath(entryPath: String, blockExecutables: Boolean = true) {
        val utf8Bytes = entryPath.toByteArray(StandardCharsets.UTF_8)
        if (utf8Bytes.isEmpty() || utf8Bytes.size > MAX_PATH_UTF8_BYTES) {
            throw OgsValidationException(
                "Invalid OTA entry path length (${utf8Bytes.size} UTF-8 bytes): '$entryPath'."
            )
        }
        for (b in utf8Bytes) {
            val u = b.toInt() and 0xFF
            if (u < 0x20 || u == 0x7F) {
                throw OgsValidationException("Control or NUL byte forbidden in OTA entry path: '$entryPath'.")
            }
        }
        if (entryPath.startsWith("/") || entryPath.contains('\\') || WINDOWS_DRIVE_REGEX.matches(entryPath)) {
            throw OgsPolicyException("Zip-slip absolute or backslash path blocked: '$entryPath'.")
        }

        val normalizedForDir = if (entryPath.endsWith("/")) entryPath.dropLast(1) else entryPath
        if (normalizedForDir.isEmpty()) {
            throw OgsPolicyException("Empty directory entry path blocked: '$entryPath'.")
        }

        val segments = normalizedForDir.split('/')
        for (seg in segments) {
            if (seg.isEmpty()) {
                throw OgsPolicyException("Empty path segment blocked in OTA entry path: '$entryPath'.")
            }
            val firstCp = Character.codePointAt(seg, 0)
            if (isUnicodeCombiningMark(firstCp)) {
                throw OgsPolicyException("Leading Unicode combining mark blocked in OTA entry path: '$entryPath'.")
            }
            val trimmedSeg = seg.trim()
            if (trimmedSeg == "." || trimmedSeg == ".." || trimmedSeg.contains("..")) {
                throw OgsPolicyException("Zip-slip traversal segment blocked in OTA entry path: '$entryPath'.")
            }
            if (blockExecutables && hasForbiddenExtension(seg)) {
                throw OgsPolicyException("Executable entry forbidden inside ASSET_PACK_ZIP: '$entryPath'.")
            }
        }
    }

    @JvmStatic
    @JvmOverloads
    fun validateBundleUrl(
        url: String,
        blockExecutables: Boolean = true,
        allowInsecureLocalhost: Boolean = false
    ) {
        val uri = OgsUrlValidator.validateApiOrBundleUrl(url, allowInsecureLocalhost)
        if (blockExecutables) {
            val rawPath = uri.rawPath ?: ""
            for (seg in rawPath.split('/', '\\')) {
                if (seg.isNotEmpty() && hasForbiddenExtension(seg)) {
                    throw OgsPolicyException("Executable bundle URL forbidden inside ASSET_PACK_ZIP: '$url'.")
                }
            }
        }
    }

    @JvmStatic
    @JvmOverloads
    fun validateEntries(entryPaths: List<String>, blockExecutables: Boolean = true) {
        for (entry in entryPaths) {
            validateEntryPath(entry, blockExecutables)
        }
    }

    @JvmStatic
    @JvmOverloads
    fun resolveSafeTargetFile(
        targetRootDir: File,
        entryPath: String,
        blockExecutables: Boolean = true
    ): File {
        validateEntryPath(entryPath, blockExecutables)
        val canonicalRoot = targetRootDir.canonicalFile
        val resolved = File(canonicalRoot, entryPath).canonicalFile
        val rootPrefix = canonicalRoot.path + File.separator
        if (resolved.path != canonicalRoot.path && !resolved.path.startsWith(rootPrefix)) {
            throw OgsPolicyException("Zip-slip canonical escape blocked: '$entryPath'.")
        }
        return resolved
    }

    @JvmStatic
    @JvmOverloads
    fun validateZipFile(
        zipFile: File,
        expectedFiles: List<OgsOtaDeltaFile> = emptyList(),
        blockExecutables: Boolean = true,
        maxInflatedBytes: Long = DEFAULT_MAX_INFLATED_BYTES,
        maxEntryCount: Int = DEFAULT_MAX_ENTRY_COUNT
    ): List<String> {
        if (!zipFile.exists() || !zipFile.isFile) {
            throw OgsValidationException("ZIP file does not exist: '${zipFile.path}'.")
        }
        val cdEntries = inspectCentralDirectoryFromFile(zipFile, maxEntryCount)
        validateCentralDirectoryEntries(cdEntries, expectedFiles, blockExecutables)
        FileInputStream(zipFile).use { fis ->
            verifyStreamInflationAndFiles(
                inputStream = fis,
                expectedFiles = expectedFiles,
                blockExecutables = blockExecutables,
                maxInflatedBytes = maxInflatedBytes,
                maxEntryCount = maxEntryCount
            )
        }
        return cdEntries.map { it.name }
    }

    @JvmStatic
    @JvmOverloads
    fun validateZipBytes(
        zipBytes: ByteArray,
        expectedFiles: List<OgsOtaDeltaFile> = emptyList(),
        blockExecutables: Boolean = true,
        maxInflatedBytes: Long = DEFAULT_MAX_INFLATED_BYTES,
        maxEntryCount: Int = DEFAULT_MAX_ENTRY_COUNT
    ): List<String> {
        val cdEntries = inspectCentralDirectoryFromBytes(zipBytes, maxEntryCount)
        validateCentralDirectoryEntries(cdEntries, expectedFiles, blockExecutables)
        ByteArrayInputStream(zipBytes).use { bais ->
            verifyStreamInflationAndFiles(
                inputStream = bais,
                expectedFiles = expectedFiles,
                blockExecutables = blockExecutables,
                maxInflatedBytes = maxInflatedBytes,
                maxEntryCount = maxEntryCount
            )
        }
        return cdEntries.map { it.name }
    }

    private data class CentralDirectoryEntry(
        val name: String,
        val versionMadeBy: Int,
        val externalFileAttrs: Int,
        val uncompressedSize: Long
    )

    private fun validateCentralDirectoryEntries(
        entries: List<CentralDirectoryEntry>,
        expectedFiles: List<OgsOtaDeltaFile>,
        blockExecutables: Boolean
    ) {
        val seen = HashSet<String>(entries.size)
        val expectedMap = expectedFiles.associateBy { it.path }

        for (entry in entries) {
            validateEntryPath(entry.name, blockExecutables)
            if (!seen.add(entry.name)) {
                throw OgsPolicyException("Duplicate ZIP entry blocked: '${entry.name}'.")
            }

            // Inspect Unix external file attributes for symlinks & special device nodes
            val hostOs = (entry.versionMadeBy ushr 8) and 0xFF
            if (hostOs == UNIX_HOST_OS) {
                val unixMode = (entry.externalFileAttrs ushr 16) and 0xFFFF
                val fileType = unixMode and UNIX_FILE_TYPE_MASK
                if (fileType == UNIX_SYMLINK_TYPE) {
                    throw OgsPolicyException("Unix symlink entry forbidden in OTA ZIP: '${entry.name}'.")
                }
                if (fileType == UNIX_CHAR_DEV_TYPE || fileType == UNIX_BLOCK_DEV_TYPE || fileType == UNIX_FIFO_TYPE) {
                    throw OgsPolicyException("Special Unix device/FIFO entry forbidden in OTA ZIP: '${entry.name}'.")
                }
            }

            val isDir = entry.name.endsWith("/")
            if (!isDir && expectedMap.isNotEmpty() && !expectedMap.containsKey(entry.name)) {
                throw OgsPolicyException(
                    "Undeclared ZIP entry '${entry.name}' is not present in signed manifest files[]."
                )
            }
        }
    }

    private fun verifyStreamInflationAndFiles(
        inputStream: InputStream,
        expectedFiles: List<OgsOtaDeltaFile>,
        blockExecutables: Boolean,
        maxInflatedBytes: Long,
        maxEntryCount: Int
    ) {
        val expectedMap = expectedFiles.associateBy { it.path }
        val seenStreamEntries = HashSet<String>()
        val matchedDeclaredFiles = HashSet<String>()
        var totalInflated = 0L
        var entryCount = 0
        val buffer = ByteArray(8192)

        ZipInputStream(inputStream, StandardCharsets.UTF_8).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                entryCount += 1
                if (entryCount > maxEntryCount) {
                    throw OgsPolicyException("ZIP archive exceeds maximum entry count ($maxEntryCount).")
                }
                val name = entry.name
                validateEntryPath(name, blockExecutables)
                if (!seenStreamEntries.add(name)) {
                    throw OgsPolicyException("Duplicate ZIP stream entry blocked: '$name'.")
                }
                if (!entry.isDirectory) {
                    val expectedDelta = if (expectedMap.isNotEmpty()) {
                        expectedMap[name] ?: throw OgsPolicyException(
                            "Undeclared ZIP entry '$name' is not present in signed manifest files[]."
                        )
                    } else null

                    val digest = if (expectedDelta != null) MessageDigest.getInstance("SHA-256") else null
                    var entryInflated = 0L
                    while (true) {
                        val read = zis.read(buffer)
                        if (read < 0) break
                        if (read > 0) {
                            entryInflated += read.toLong()
                            totalInflated += read.toLong()
                            if (totalInflated > maxInflatedBytes) {
                                throw OgsPolicyException(
                                    "ZIP inflated size exceeds safety limit ($maxInflatedBytes bytes)."
                                )
                            }
                            if (expectedDelta != null && entryInflated > expectedDelta.sizeBytes) {
                                throw OgsOtaVerificationException(
                                    "OTA_FILE_SIZE_MISMATCH",
                                    "ZIP entry '$name' inflated size exceeds declared ${expectedDelta.sizeBytes} bytes."
                                )
                            }
                            digest?.update(buffer, 0, read)
                        }
                    }

                    if (expectedDelta != null) {
                        if (entryInflated != expectedDelta.sizeBytes) {
                            throw OgsOtaVerificationException(
                                "OTA_FILE_SIZE_MISMATCH",
                                "ZIP entry '$name' size $entryInflated does not match declared ${expectedDelta.sizeBytes}."
                            )
                        }
                        val actualSha = digest!!.digest().joinToString("") { "%02x".format(it) }
                        if (!actualSha.equals(expectedDelta.sha256, ignoreCase = true)) {
                            throw OgsOtaVerificationException(
                                "OTA_FILE_SHA256_MISMATCH",
                                "ZIP entry '$name' sha256 mismatch."
                            )
                        }
                        matchedDeclaredFiles.add(name)
                    }
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }

        if (expectedMap.isNotEmpty() && matchedDeclaredFiles.size != expectedMap.size) {
            val missing = expectedMap.keys - matchedDeclaredFiles
            throw OgsOtaVerificationException(
                "OTA_MISSING_DECLARED_FILES",
                "ZIP archive missing declared manifest files: ${missing.sorted().joinToString(", ")}."
            )
        }
    }

    private fun inspectCentralDirectoryFromFile(file: File, maxEntryCount: Int): List<CentralDirectoryEntry> {
        RandomAccessFile(file, "r").use { raf ->
            val fileLen = raf.length()
            if (fileLen < 22L) {
                throw OgsValidationException("Invalid ZIP archive: file too small ($fileLen bytes).")
            }
            val searchSize = minOf(fileLen, 65_557L).toInt()
            val tail = ByteArray(searchSize)
            raf.seek(fileLen - searchSize)
            raf.readFully(tail)

            val eocdRelOffset = findEocdOffset(tail)
                ?: throw OgsValidationException("Invalid ZIP archive: missing End of Central Directory.")
            val totalEntries = readUInt16Le(tail, eocdRelOffset + 10)
            val cdSize = readUInt32Le(tail, eocdRelOffset + 12)
            val cdOffset = readUInt32Le(tail, eocdRelOffset + 16)

            if (totalEntries > maxEntryCount) {
                throw OgsPolicyException("ZIP archive exceeds maximum entry count ($maxEntryCount).")
            }
            if (cdOffset < 0L || cdSize < 0L || cdOffset + cdSize > fileLen) {
                throw OgsValidationException("Invalid ZIP Central Directory bounds.")
            }
            if (cdSize > 64L * 1024L * 1024L) {
                throw OgsPolicyException("ZIP Central Directory exceeds safety limit.")
            }
            val cdBytes = ByteArray(cdSize.toInt())
            raf.seek(cdOffset)
            raf.readFully(cdBytes)
            return parseCentralDirectoryBuffer(cdBytes, totalEntries, maxEntryCount)
        }
    }

    private fun inspectCentralDirectoryFromBytes(bytes: ByteArray, maxEntryCount: Int): List<CentralDirectoryEntry> {
        if (bytes.size < 22) {
            throw OgsValidationException("Invalid ZIP archive: payload too small (${bytes.size} bytes).")
        }
        val searchStart = maxOf(0, bytes.size - 65_557)
        val tail = bytes.copyOfRange(searchStart, bytes.size)
        val eocdRelOffset = findEocdOffset(tail)
            ?: throw OgsValidationException("Invalid ZIP archive: missing End of Central Directory.")
        val totalEntries = readUInt16Le(tail, eocdRelOffset + 10)
        val cdSize = readUInt32Le(tail, eocdRelOffset + 12)
        val cdOffset = readUInt32Le(tail, eocdRelOffset + 16)

        if (totalEntries > maxEntryCount) {
            throw OgsPolicyException("ZIP archive exceeds maximum entry count ($maxEntryCount).")
        }
        if (cdOffset < 0L || cdSize < 0L || cdOffset + cdSize > bytes.size.toLong()) {
            throw OgsValidationException("Invalid ZIP Central Directory bounds.")
        }
        val cdBytes = bytes.copyOfRange(cdOffset.toInt(), (cdOffset + cdSize).toInt())
        return parseCentralDirectoryBuffer(cdBytes, totalEntries, maxEntryCount)
    }

    private fun findEocdOffset(tail: ByteArray): Int? {
        for (i in tail.size - 22 downTo 0) {
            if (readInt32Le(tail, i) == ZIP_EOCD_SIG) {
                val commentLen = readUInt16Le(tail, i + 20)
                if (i + 22 + commentLen == tail.size) {
                    return i
                }
            }
        }
        return null
    }

    private fun parseCentralDirectoryBuffer(
        cdBytes: ByteArray,
        expectedEntries: Int,
        maxEntryCount: Int
    ): List<CentralDirectoryEntry> {
        val entries = ArrayList<CentralDirectoryEntry>(minOf(expectedEntries, maxEntryCount))
        var pos = 0
        while (pos < cdBytes.size) {
            if (pos + 46 > cdBytes.size) {
                throw OgsValidationException("Truncated ZIP Central Directory header.")
            }
            val sig = readInt32Le(cdBytes, pos)
            if (sig != ZIP_CD_SIG) {
                throw OgsValidationException("Corrupt ZIP Central Directory signature.")
            }
            val versionMadeBy = readUInt16Le(cdBytes, pos + 4)
            val uncompressedSize = readUInt32Le(cdBytes, pos + 24)
            val nameLen = readUInt16Le(cdBytes, pos + 28)
            val extraLen = readUInt16Le(cdBytes, pos + 30)
            val commentLen = readUInt16Le(cdBytes, pos + 32)
            val externalAttrs = readInt32Le(cdBytes, pos + 38)

            val nameStart = pos + 46
            val nextPos = nameStart + nameLen + extraLen + commentLen
            if (nextPos > cdBytes.size) {
                throw OgsValidationException("Truncated ZIP Central Directory entry.")
            }
            val name = String(cdBytes, nameStart, nameLen, StandardCharsets.UTF_8)
            entries += CentralDirectoryEntry(
                name = name,
                versionMadeBy = versionMadeBy,
                externalFileAttrs = externalAttrs,
                uncompressedSize = uncompressedSize
            )
            if (entries.size > maxEntryCount) {
                throw OgsPolicyException("ZIP archive exceeds maximum entry count ($maxEntryCount).")
            }
            pos = nextPos
        }
        return entries
    }

    private fun readUInt16Le(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readInt32Le(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun readUInt32Le(buf: ByteArray, offset: Int): Long =
        readInt32Le(buf, offset).toLong() and 0xFFFFFFFFL
}
