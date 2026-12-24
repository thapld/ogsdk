import { attachWindowOgsGlobal } from "../../core/client.ts";
import { OgsValidationError } from "../../core/errors.ts";
import type { OgsBillingProfile, OgsInitConfig } from "../../core/types.ts";
import {
  NON_STORE_OTA_BUNDLE_TYPES,
  OgsClient,
  createNonStoreGlobalOgsBridge,
  type OgsNonStoreGlobalBridge,
} from "../shared-non-store.ts";

export * from "../../core/index.ts";
export * from "../shared-non-store.ts";

export interface QuickSdkCheckUserRequest {
  readonly uid: string;
  readonly token: string;
  readonly product_code?: string;
}

export interface QuickSdkCheckUserResponse {
  readonly status: boolean;
  readonly message: string;
  readonly data: {
    readonly uid: string;
    readonly isGuest: boolean;
    readonly age: number;
  };
}

export const QUICKSDK_SHIM_PROFILE: OgsBillingProfile = Object.freeze({
  buildProfile: "QUICKSDK_SHIM",
  allowedProviders: Object.freeze([
    "APPLE_IAP",
    "GOOGLE_IAP",
    "VNPAY",
    "MOMO",
    "VIETQR",
    "OGS_PLATFORM_COIN",
  ]),
  allowedFeatures: Object.freeze([
    "QUICKSDK_COMPAT",
    "LEGACY_UID_LINK",
    "MULTI_SERVER_ROLES",
    "DYNAMIC_CHECKOUT",
    "REWARDED_ADS_SSV",
    "REMOTE_CONFIG",
    "OTA_HOT_UPDATE",
    "OTA_DIRECT_APK",
  ]),
  allowedOtaBundleTypes: NON_STORE_OTA_BUNDLE_TYPES,
});

export class QuickSdkShimClient extends OgsClient {
  constructor(config: OgsInitConfig) {
    super(config, QUICKSDK_SHIM_PROFILE);
  }

  async checkUserInfo(
    request: QuickSdkCheckUserRequest,
    method: "GET" | "POST" = "POST",
  ): Promise<QuickSdkCheckUserResponse> {
    if (!request.uid || !request.token) {
      throw new OgsValidationError("uid and token are required for QuickSDK checkUserInfo.");
    }
    if (method === "GET") {
      return this.transport.requestJson<QuickSdkCheckUserResponse>({
        method: "GET",
        path: "/compat/quicksdk/checkUserInfo",
        query: {
          uid: request.uid,
          token: request.token,
          product_code: request.product_code,
        },
      });
    }
    return this.transport.requestJson<QuickSdkCheckUserResponse>({
      method: "POST",
      path: "/compat/quicksdk/checkUserInfo",
      body: {
        uid: request.uid,
        token: request.token,
        ...(request.product_code ? { product_code: request.product_code } : {}),
      },
    });
  }
}

export function createQuickSdkShimClient(config: OgsInitConfig): QuickSdkShimClient {
  return new QuickSdkShimClient(config);
}

export interface QuickSdkGlobalBridge extends OgsNonStoreGlobalBridge<QuickSdkShimClient> {
  checkUserInfo(
    request: QuickSdkCheckUserRequest,
    method?: "GET" | "POST",
  ): Promise<QuickSdkCheckUserResponse>;
}

export function createGlobalOgsBridge(): QuickSdkGlobalBridge {
  const base = createNonStoreGlobalOgsBridge(
    (config) => new QuickSdkShimClient(config),
    QUICKSDK_SHIM_PROFILE.buildProfile,
  );
  return {
    ...base,
    checkUserInfo(request, method) {
      return base.getClient().checkUserInfo(request, method);
    },
    async invokeProfileMethod(methodName, payload, idempotencyKey = ""): Promise<unknown> {
      if (methodName === "checkUserInfo") {
        const parsed =
          typeof payload === "string"
            ? (JSON.parse(payload) as QuickSdkCheckUserRequest)
            : (payload as QuickSdkCheckUserRequest);
        return base.getClient().checkUserInfo(parsed);
      }
      return base.invokeProfileMethod(methodName, payload, idempotencyKey);
    },
  };
}

export { attachWindowOgsGlobal };
