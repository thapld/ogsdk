package com.ogsstudio.sdk.profile

import com.ogsstudio.sdk.OgsOtaCanonical
import com.ogsstudio.sdk.OgsOtaCheckRequest
import com.ogsstudio.sdk.OgsOtaCheckResult
import com.ogsstudio.sdk.OgsOtaDownloadResult
import com.ogsstudio.sdk.OgsOtaFileDownloadResult
import com.ogsstudio.sdk.OgsOtaManifest
import com.ogsstudio.sdk.OgsPolicyException
import com.ogsstudio.sdk.OgsSdk
import com.ogsstudio.sdk.OgsValidationException
import java.io.File

/**
 * Isolated non-store Android DIRECT_APK installer shared exclusively across
 * non-store flavors (webPortalMiniapp, whitelabelCasino, quicksdkShim) via src/nonStore/kotlin.
 * Strictly NEVER compiled into main or storeSafe.
 */
interface OgsAndroidPackageInstallerAdapter {
    fun installApkFile(apkFile: File, mimeType: String, manifest: OgsOtaManifest) {
        installApkBytes(apkFile.readBytes(), mimeType, manifest)
    }

    fun installApkBytes(apkBytes: ByteArray, mimeType: String, manifest: OgsOtaManifest) {
        throw UnsupportedOperationException("Implement installApkFile or installApkBytes.")
    }
}

class OgsDirectPackageInstaller(private val sdk: OgsSdk) {
    init {
        if (sdk.buildProfile() == "STORE_SAFE") {
            throw OgsPolicyException("OgsDirectPackageInstaller cannot run under STORE_SAFE.")
        }
    }

    @JvmOverloads
    fun checkForDirectApk(
        channel: String = "prod",
        nativeVersion: String = sdk.config.version,
        bundleVersion: String = sdk.config.initialBundleVersion,
        deviceId: String? = null,
        openid: String? = null
    ): OgsOtaCheckResult = sdk.ota.checkForUpdate(
        OgsOtaCheckRequest(
            platform = "android",
            channel = channel,
            bundleType = DIRECT_APK_BUNDLE_TYPE,
            nativeVersion = nativeVersion,
            bundleVersion = bundleVersion,
            deviceId = deviceId,
            openid = openid
        )
    )

    @JvmOverloads
    fun downloadAndInstallToFile(
        manifest: OgsOtaManifest,
        destinationFile: File,
        installer: OgsAndroidPackageInstallerAdapter,
        maxRetries: Int = 3,
        onProgress: ((Long, Long) -> Unit)? = null
    ): OgsOtaFileDownloadResult {
        validateDirectApkManifest(manifest)
        val downloaded = sdk.ota.downloadBundleToFile(
            manifest = manifest,
            destinationFile = destinationFile,
            maxRetries = maxRetries,
            onProgress = onProgress
        )
        installer.installApkFile(downloaded.file, DIRECT_APK_MIME_TYPE, manifest)
        return downloaded
    }

    @JvmOverloads
    fun downloadAndInstall(
        manifest: OgsOtaManifest,
        installer: OgsAndroidPackageInstallerAdapter,
        existingBytes: ByteArray = ByteArray(0)
    ): OgsOtaDownloadResult {
        validateDirectApkManifest(manifest)
        val downloaded = sdk.ota.downloadBundleResumable(manifest, existingBytes = existingBytes)
        installer.installApkBytes(downloaded.data, DIRECT_APK_MIME_TYPE, manifest)
        return downloaded
    }

    private fun validateDirectApkManifest(manifest: OgsOtaManifest) {
        if (sdk.buildProfile() == "STORE_SAFE") {
            throw OgsPolicyException("OgsDirectPackageInstaller cannot run under STORE_SAFE.")
        }
        if (manifest.bundleType != DIRECT_APK_BUNDLE_TYPE) {
            throw OgsValidationException(
                "Expected bundle_type=$DIRECT_APK_BUNDLE_TYPE, got ${manifest.bundleType}."
            )
        }
        if (manifest.platform != "android") {
            throw OgsValidationException("DIRECT_APK is only supported on android platform.")
        }
        sdk.ota.verifyManifestForExecution(
            manifest = manifest,
            requireSignature = manifest.channel == "prod"
        )
    }

    companion object {
        const val DIRECT_APK_BUNDLE_TYPE = "DIRECT_APK"
        const val DIRECT_APK_MIME_TYPE = "application/vnd.android.package-archive"

        @JvmField
        val NON_STORE_BUNDLE_TYPES: List<String> =
            OgsOtaCanonical.STORE_SAFE_BUNDLE_TYPES + DIRECT_APK_BUNDLE_TYPE
    }
}
