import { OgsPolicyError, OgsValidationError } from "../core/errors.ts";
import {
  OgsOtaClient,
  STORE_SAFE_OTA_BUNDLE_TYPES,
  type OtaCheckResult,
  type OtaDownloadedBundle,
  type OtaDownloadOptions,
  type OtaManifestResponse,
} from "../core/ota.ts";

/**
 * Non-store DIRECT_APK OTA updater isolated strictly outside STORE_SAFE and core bundles.
 * Exported exclusively by WEB_PORTAL_MINIAPP, WHITELABEL_CASINO, and QUICKSDK_SHIM profiles.
 */
export const DIRECT_APK_BUNDLE_TYPE = "DIRECT_APK" as const;
export const DIRECT_APK_MIME_TYPE = "application/vnd.android.package-archive" as const;

export const NON_STORE_OTA_BUNDLE_TYPES = Object.freeze([
  ...STORE_SAFE_OTA_BUNDLE_TYPES,
  DIRECT_APK_BUNDLE_TYPE,
]);

export interface DirectApkInstallerBridge {
  installPackage(apkBytes: Uint8Array, mimeType: typeof DIRECT_APK_MIME_TYPE, manifest: OtaManifestResponse): Promise<void> | void;
}

export interface DirectApkCheckRequest {
  readonly tenantId?: string;
  readonly appId?: string;
  readonly channel: "dev" | "staging" | "prod";
  readonly nativeVersion: string;
  readonly bundleVersion: string;
  readonly deviceId?: string;
  readonly openid?: string;
  readonly deviceIdHash?: string;
  readonly requireSignature?: boolean;
}

export class DirectApkUpdater {
  private readonly otaClient: OgsOtaClient;
  private readonly buildProfile: string;

  constructor(otaClient: OgsOtaClient, buildProfile: string) {
    if (buildProfile === "STORE_SAFE") {
      throw new OgsPolicyError("DirectApkUpdater cannot be instantiated under STORE_SAFE.");
    }
    this.otaClient = otaClient;
    this.buildProfile = buildProfile;
  }

  async checkForApkUpdate(request: DirectApkCheckRequest): Promise<OtaCheckResult> {
    return this.otaClient.checkForUpdate({
      tenantId: request.tenantId,
      appId: request.appId,
      platform: "android",
      channel: request.channel,
      bundleType: DIRECT_APK_BUNDLE_TYPE,
      nativeVersion: request.nativeVersion,
      bundleVersion: request.bundleVersion,
      deviceId: request.deviceId,
      openid: request.openid,
      deviceIdHash: request.deviceIdHash,
      requireSignature: request.requireSignature,
    });
  }

  async downloadAndInstallApk(
    manifest: OtaManifestResponse,
    installer: DirectApkInstallerBridge,
    options?: OtaDownloadOptions,
  ): Promise<OtaDownloadedBundle> {
    if (manifest.bundle_type !== DIRECT_APK_BUNDLE_TYPE) {
      throw new OgsValidationError(
        `DirectApkUpdater requires bundle_type='${DIRECT_APK_BUNDLE_TYPE}', got '${manifest.bundle_type}'.`,
      );
    }
    if (manifest.platform !== "android") {
      throw new OgsValidationError(
        `DirectApkUpdater only supports platform='android', got '${manifest.platform}'.`,
      );
    }
    if (this.buildProfile === "STORE_SAFE") {
      throw new OgsPolicyError("DIRECT_APK installation is forbidden in STORE_SAFE.");
    }
    if (manifest.build_profile !== this.buildProfile) {
      throw new OgsPolicyError(
        `Manifest build_profile '${manifest.build_profile}' does not match DirectApkUpdater profile '${this.buildProfile}'.`,
      );
    }

    const downloaded = await this.otaClient.downloadBundle(manifest, {
      ...options,
      expectedPlatform: "android",
      expectedBundleType: DIRECT_APK_BUNDLE_TYPE,
    });
    await installer.installPackage(downloaded.data, DIRECT_APK_MIME_TYPE, manifest);
    return downloaded;
  }
}
