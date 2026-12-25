import {
  OgsCoreClient,
  createCoreGlobalOgsBridge,
  type OgsGlobalBridge,
} from "../core/client.ts";
import { assertDecimalAmount } from "../core/decimal.ts";
import { OgsPolicyError, OgsValidationError } from "../core/errors.ts";
import type { OgsAuthNamespace, OgsIapNamespace } from "../core/gameservices.ts";
import type {
  AuthTokenPairResponse,
  BillingOrderResponse,
  OgsBillingProfile,
  OgsInitConfig,
  TargetScope,
} from "../core/types.ts";
import { validateIdempotencyKey, validateTargetScope } from "../core/validators.ts";
import {
  DirectApkUpdater,
  NON_STORE_OTA_BUNDLE_TYPES,
  type DirectApkCheckRequest,
  type DirectApkInstallerBridge,
} from "./direct-apk.ts";
import type { OtaCheckResult, OtaDownloadOptions, OtaDownloadedBundle, OtaManifestResponse } from "../core/ota.ts";

export * from "./direct-apk.ts";

export const PHONE_E164_PATTERN = /^\+[1-9][0-9]{6,14}$/;
export const OTP_CODE_PATTERN = /^[0-9]{6}$/;

export type DynamicCheckoutFlowType =
  | "STORE_IAP"
  | "NATIVE_QR"
  | "REDIRECT_WEBVIEW"
  | "PLATFORM_COIN";

export type SmsOtpPurpose = "LOGIN_OTP" | "BIND_PHONE" | "STEP_UP_MFA" | "RECOVERY";
export type TelegramOtpPurpose = "LOGIN_OTP" | "STEP_UP_MFA" | "SECURITY_NOTICE";

export interface TelegramMiniAppLoginRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly channel?: string;
  readonly init_data: string;
  readonly start_param?: string;
  readonly device_id?: string;
  readonly platform?: string;
  readonly use_cookie?: boolean;
  readonly captcha_provider?: string;
  readonly captcha_token?: string;
  readonly device_proof?: string;
}

export interface LegacyUidLinkRequest {
  readonly app_id?: string;
  readonly legacy_provider: string;
  readonly legacy_uid: string;
  readonly proof_token: string;
}

export interface LegacyUidLinkResponse {
  readonly openid: string;
  readonly app_id: string;
  readonly legacy_uid: string;
}

export interface CreateCheckoutOrderRequest {
  readonly sku_id: string;
  readonly provider: string;
  readonly target_scope?: TargetScope;
  readonly out_order_no?: string;
  readonly return_url?: string;
}

export interface SendSmsOtpRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly country_code: string;
  readonly phone_e164: string;
  readonly purpose: SmsOtpPurpose;
  readonly device_fingerprint?: string;
}

export interface OtpDispatchResponse {
  readonly dispatch_id: string;
  readonly cooldown_sec: number;
}

export interface VerifySmsOtpRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly dispatch_id: string;
  readonly otp_code: string;
}

export interface VerifySmsOtpResponse {
  readonly verified: boolean;
  readonly auth?: AuthTokenPairResponse;
}

export interface SendTelegramOtpRequest {
  readonly tenant_id?: string;
  readonly app_id?: string;
  readonly telegram_user_id: string;
  readonly purpose: TelegramOtpPurpose;
}

export interface OgsNonStoreAuthNamespace extends OgsAuthNamespace {
  loginTelegramMiniApp(
    requestOrInitData: TelegramMiniAppLoginRequest | string,
  ): Promise<AuthTokenPairResponse>;
  linkLegacyUid(request: LegacyUidLinkRequest): Promise<LegacyUidLinkResponse>;
  sendSmsOtp(request: SendSmsOtpRequest, idempotencyKey: string): Promise<OtpDispatchResponse>;
  verifySmsOtp(request: VerifySmsOtpRequest): Promise<VerifySmsOtpResponse>;
  sendTelegramOtp(
    request: SendTelegramOtpRequest,
    idempotencyKey: string,
  ): Promise<OtpDispatchResponse>;
}

export interface OgsNonStoreIapNamespace extends OgsIapNamespace {
  createCheckoutOrder(
    request: CreateCheckoutOrderRequest,
    idempotencyKey: string,
  ): Promise<BillingOrderResponse>;
}

/**
 * Extended non-store OGSDK client adding Dynamic Checkout orders, Telegram Mini App login,
 * SMS/Telegram OTP messaging, and legacy UID linking. Never imported by STORE_SAFE.
 */
export class OgsClient extends OgsCoreClient {
  readonly directApk: DirectApkUpdater;
  override readonly auth: OgsNonStoreAuthNamespace;
  override readonly iap: OgsNonStoreIapNamespace;

  constructor(config: OgsInitConfig, profile: OgsBillingProfile) {
    super(config, {
      ...profile,
      allowedOtaBundleTypes: profile.allowedOtaBundleTypes ?? NON_STORE_OTA_BUNDLE_TYPES,
    });
    this.directApk = new DirectApkUpdater(this.ota, profile.buildProfile);
    this.auth = {
      ...this.createBaseAuthNamespace(),
      loginTelegramMiniApp: (req) => this.loginTelegramMiniApp(req),
      linkLegacyUid: (req) => this.linkLegacyUid(req),
      sendSmsOtp: (req, key) => this.sendSmsOtp(req, key),
      verifySmsOtp: (req) => this.verifySmsOtp(req),
      sendTelegramOtp: (req, key) => this.sendTelegramOtp(req, key),
    };
    this.iap = {
      ...this.createBaseIapNamespace(),
      createCheckoutOrder: (req, key) => this.createCheckoutOrder(req, key),
    };
  }

  async loginTelegramMiniApp(
    requestOrInitData: TelegramMiniAppLoginRequest | string,
  ): Promise<AuthTokenPairResponse> {
    const request: TelegramMiniAppLoginRequest =
      typeof requestOrInitData === "string"
        ? { init_data: requestOrInitData }
        : requestOrInitData;
    if (!request.init_data) {
      throw new OgsValidationError("init_data is required for Telegram Mini App login.");
    }
    const useCookie = request.use_cookie ?? this.initConfig.useCookieRefresh ?? false;
    const boundDeviceId = this.resolveBoundDeviceId(request.device_id, request.device_proof);
    const session = await this.transport.requestJson<AuthTokenPairResponse>({
      method: "POST",
      path: "/v1/auth/telegram/miniapp",
      includeCredentials: useCookie,
      extraHeaders: this.buildSecurityHeaders({ captcha: request }),
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        init_data: request.init_data,
        ...(request.channel ? { channel: request.channel } : {}),
        ...(request.start_param ? { start_param: request.start_param } : {}),
        ...(boundDeviceId ? { device_id: boundDeviceId } : {}),
        ...(request.platform ?? this.initConfig.platform
          ? { platform: request.platform ?? this.initConfig.platform }
          : {}),
        ...(useCookie ? { use_cookie: true } : {}),
      },
    });
    return this.persistSession(session, boundDeviceId);
  }

  async linkLegacyUid(request: LegacyUidLinkRequest): Promise<LegacyUidLinkResponse> {
    if (!request.legacy_provider || !request.legacy_uid || !request.proof_token) {
      throw new OgsValidationError(
        "legacy_provider, legacy_uid, and proof_token are required to link legacy UID.",
      );
    }
    return this.transport.requestJson<LegacyUidLinkResponse>({
      method: "POST",
      path: "/v1/auth/legacy/link",
      auth: true,
      body: {
        app_id: request.app_id ?? this.initConfig.appId,
        legacy_provider: request.legacy_provider,
        legacy_uid: request.legacy_uid,
        proof_token: request.proof_token,
      },
    });
  }

  async createCheckoutOrder(
    request: CreateCheckoutOrderRequest,
    idempotencyKey: string,
  ): Promise<BillingOrderResponse> {
    this.assertProviderAllowed(request.provider);
    validateIdempotencyKey(idempotencyKey);
    validateTargetScope(request.target_scope);
    if (request.out_order_no !== undefined && request.out_order_no.length > 64) {
      throw new OgsValidationError("out_order_no must be at most 64 characters.");
    }
    const order = await this.transport.requestJson<BillingOrderResponse>({
      method: "POST",
      path: "/v1/billing/orders",
      auth: true,
      idempotencyKey,
      body: {
        sku_id: request.sku_id,
        build_profile: this.profile.buildProfile,
        provider: request.provider,
        ...(request.target_scope ? { target_scope: request.target_scope } : {}),
        ...(request.out_order_no ? { out_order_no: request.out_order_no } : {}),
        ...(request.return_url ? { return_url: request.return_url } : {}),
      },
    });
    assertDecimalAmount(order.gross_fiat_dec, "gross_fiat_dec");
    return order;
  }

  async sendSmsOtp(
    request: SendSmsOtpRequest,
    idempotencyKey: string,
  ): Promise<OtpDispatchResponse> {
    validateIdempotencyKey(idempotencyKey);
    if (!/^[A-Z]{2}$/.test(request.country_code)) {
      throw new OgsValidationError("country_code must be an ISO-3166 alpha-2 uppercase code.");
    }
    if (!PHONE_E164_PATTERN.test(request.phone_e164)) {
      throw new OgsValidationError("phone_e164 must be a valid E.164 phone number.");
    }
    return this.transport.requestJson<OtpDispatchResponse>({
      method: "POST",
      path: "/v1/messaging/sms/otp",
      idempotencyKey,
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        country_code: request.country_code,
        phone_e164: request.phone_e164,
        purpose: request.purpose,
        ...(request.device_fingerprint ? { device_fingerprint: request.device_fingerprint } : {}),
      },
    });
  }

  async verifySmsOtp(request: VerifySmsOtpRequest): Promise<VerifySmsOtpResponse> {
    if (!request.dispatch_id) {
      throw new OgsValidationError("dispatch_id is required.");
    }
    if (!OTP_CODE_PATTERN.test(request.otp_code)) {
      throw new OgsValidationError("otp_code must be exactly 6 numeric digits.");
    }
    const result = await this.transport.requestJson<VerifySmsOtpResponse>({
      method: "POST",
      path: "/v1/messaging/sms/otp/verify",
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        dispatch_id: request.dispatch_id,
        otp_code: request.otp_code,
      },
    });
    if (result.verified && result.auth) {
      this.sessionStore.set(result.auth);
    }
    return result;
  }

  async sendTelegramOtp(
    request: SendTelegramOtpRequest,
    idempotencyKey: string,
  ): Promise<OtpDispatchResponse> {
    validateIdempotencyKey(idempotencyKey);
    if (!request.telegram_user_id) {
      throw new OgsValidationError("telegram_user_id is required.");
    }
    return this.transport.requestJson<OtpDispatchResponse>({
      method: "POST",
      path: "/v1/messaging/telegram/otp",
      idempotencyKey,
      body: {
        tenant_id: this.resolveTenantId(request.tenant_id),
        app_id: request.app_id ?? this.initConfig.appId,
        telegram_user_id: request.telegram_user_id,
        purpose: request.purpose,
      },
    });
  }
}

export interface OgsNonStoreGlobalBridge<T extends OgsClient = OgsClient>
  extends OgsGlobalBridge<T> {
  loginTelegramMiniApp(
    request: TelegramMiniAppLoginRequest | Record<string, unknown> | string,
  ): Promise<AuthTokenPairResponse>;
  linkLegacyUid(
    request: LegacyUidLinkRequest | Record<string, unknown> | string,
  ): Promise<LegacyUidLinkResponse>;
  createCheckoutOrder(
    request: CreateCheckoutOrderRequest | Record<string, unknown> | string,
    idempotencyKey: string,
  ): Promise<BillingOrderResponse>;
  sendSmsOtp(
    request: SendSmsOtpRequest | Record<string, unknown> | string,
    idempotencyKey: string,
  ): Promise<OtpDispatchResponse>;
  verifySmsOtp(
    request: VerifySmsOtpRequest | Record<string, unknown> | string,
  ): Promise<VerifySmsOtpResponse>;
  sendTelegramOtp(
    request: SendTelegramOtpRequest | Record<string, unknown> | string,
    idempotencyKey: string,
  ): Promise<OtpDispatchResponse>;
  readonly directApk: {
    checkForApkUpdate(request: DirectApkCheckRequest): Promise<OtaCheckResult>;
    downloadAndInstallApk(
      manifest: OtaManifestResponse,
      installer: DirectApkInstallerBridge,
      options?: OtaDownloadOptions,
    ): Promise<OtaDownloadedBundle>;
  };
}

function parseNonStoreObj(raw: unknown, label: string): Record<string, unknown> {
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      throw new OgsValidationError(`Invalid JSON string for ${label}.`);
    }
  }
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  throw new OgsValidationError(`${label} must be an object or JSON string.`);
}

export function createNonStoreGlobalOgsBridge<T extends OgsClient>(
  factory: (config: OgsInitConfig, buildProfile?: string) => T,
  expectedProfile?: string,
): OgsNonStoreGlobalBridge<T> {
  const base = createCoreGlobalOgsBridge<T>(factory, expectedProfile);

  const extended: OgsNonStoreGlobalBridge<T> = {
    ...base,
    loginTelegramMiniApp(request) {
      const r = parseNonStoreObj(request, "loginTelegramMiniApp");
      return base.getClient().loginTelegramMiniApp({
        tenant_id: (r.tenant_id ?? r.tenantId) as string | undefined,
        app_id: (r.app_id ?? r.appId) as string | undefined,
        init_data: String(r.init_data ?? r.initData ?? ""),
        start_param: (r.start_param ?? r.startParam) as string | undefined,
      });
    },
    linkLegacyUid(request) {
      const r = parseNonStoreObj(request, "linkLegacyUid");
      return base.getClient().linkLegacyUid({
        app_id: (r.app_id ?? r.appId) as string | undefined,
        legacy_provider: String(r.legacy_provider ?? r.legacyProvider ?? ""),
        legacy_uid: String(r.legacy_uid ?? r.legacyUid ?? ""),
        proof_token: String(r.proof_token ?? r.proofToken ?? ""),
      });
    },
    createCheckoutOrder(request, idempotencyKey) {
      const r = parseNonStoreObj(request, "createCheckoutOrder");
      return base.getClient().createCheckoutOrder(
        {
          sku_id: String(r.sku_id ?? r.skuId ?? ""),
          provider: String(r.provider ?? ""),
          target_scope: (r.target_scope ?? r.targetScope) as TargetScope | undefined,
          out_order_no: (r.out_order_no ?? r.outOrderNo) as string | undefined,
          return_url: (r.return_url ?? r.returnUrl) as string | undefined,
        },
        idempotencyKey,
      );
    },
    sendSmsOtp(request, idempotencyKey) {
      const r = parseNonStoreObj(request, "sendSmsOtp");
      return base.getClient().sendSmsOtp(
        {
          tenant_id: (r.tenant_id ?? r.tenantId) as string | undefined,
          app_id: (r.app_id ?? r.appId) as string | undefined,
          country_code: String(r.country_code ?? r.countryCode ?? ""),
          phone_e164: String(r.phone_e164 ?? r.phoneE164 ?? ""),
          purpose: (r.purpose ?? "LOGIN_OTP") as SmsOtpPurpose,
          device_fingerprint: (r.device_fingerprint ?? r.deviceFingerprint) as string | undefined,
        },
        idempotencyKey,
      );
    },
    verifySmsOtp(request) {
      const r = parseNonStoreObj(request, "verifySmsOtp");
      return base.getClient().verifySmsOtp({
        tenant_id: (r.tenant_id ?? r.tenantId) as string | undefined,
        app_id: (r.app_id ?? r.appId) as string | undefined,
        dispatch_id: String(r.dispatch_id ?? r.dispatchId ?? ""),
        otp_code: String(r.otp_code ?? r.otpCode ?? ""),
      });
    },
    sendTelegramOtp(request, idempotencyKey) {
      const r = parseNonStoreObj(request, "sendTelegramOtp");
      return base.getClient().sendTelegramOtp(
        {
          tenant_id: (r.tenant_id ?? r.tenantId) as string | undefined,
          app_id: (r.app_id ?? r.appId) as string | undefined,
          telegram_user_id: String(r.telegram_user_id ?? r.telegramUserId ?? ""),
          purpose: (r.purpose ?? "LOGIN_OTP") as TelegramOtpPurpose,
        },
        idempotencyKey,
      );
    },
    directApk: {
      checkForApkUpdate(request) {
        return base.getClient().directApk.checkForApkUpdate(request);
      },
      downloadAndInstallApk(manifest, installer, options) {
        return base.getClient().directApk.downloadAndInstallApk(manifest, installer, options);
      },
    },
    async invokeProfileMethod(methodName, payload, idempotencyKey = ""): Promise<unknown> {
      switch (methodName) {
        case "loginTelegramMiniApp":
          return extended.loginTelegramMiniApp(payload as Record<string, unknown> | string);
        case "linkLegacyUid":
          return extended.linkLegacyUid(payload as Record<string, unknown> | string);
        case "createCheckoutOrder":
          return extended.createCheckoutOrder(
            payload as Record<string, unknown> | string,
            idempotencyKey,
          );
        case "sendSmsOtp":
          return extended.sendSmsOtp(payload as Record<string, unknown> | string, idempotencyKey);
        case "verifySmsOtp":
          return extended.verifySmsOtp(payload as Record<string, unknown> | string);
        case "sendTelegramOtp":
          return extended.sendTelegramOtp(
            payload as Record<string, unknown> | string,
            idempotencyKey,
          );
        default:
          throw new OgsPolicyError(
            `Unknown profile method '${methodName}' under '${expectedProfile ?? "NON_STORE"}'.`,
          );
      }
    },
  };

  return extended;
}
