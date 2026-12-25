import type { AltchaChallenge, CloudSaveSlot, StepUpMethod } from "./types.ts";

export interface OgsErrorOptions {
  readonly code: string;
  readonly message: string;
  readonly httpStatus?: number;
  readonly requestId?: string;
  readonly type?: string;
  readonly title?: string;
  readonly detail?: string;
  readonly instance?: string;
  readonly cause?: unknown;
}

/**
 * Structured error supporting both RFC 7807 Problem Details (application/problem+json)
 * and OGS v1 ErrorResponse ({ code, message, request_id }).
 */
export class OgsError extends Error {
  readonly code: string;
  readonly httpStatus: number;
  readonly requestId?: string;
  readonly type?: string;
  readonly title?: string;
  readonly detail?: string;
  readonly instance?: string;
  readonly retryable: boolean;

  constructor(options: OgsErrorOptions) {
    super(options.message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "OgsError";
    this.code = options.code;
    this.httpStatus = options.httpStatus ?? 0;
    this.requestId = options.requestId;
    this.type = options.type;
    this.title = options.title;
    this.detail = options.detail;
    this.instance = options.instance;
    this.retryable = this.httpStatus === 429 || (this.httpStatus >= 500 && this.httpStatus <= 599);
  }
}

export class OgsValidationError extends OgsError {
  constructor(message: string) {
    super({
      code: "OGS_VALIDATION_ERROR",
      message,
      httpStatus: 0,
    });
    this.name = "OgsValidationError";
  }
}

export class OgsPolicyError extends OgsError {
  constructor(message: string) {
    super({
      code: "OGS_PROFILE_POLICY_DENIED",
      message,
      httpStatus: 403,
    });
    this.name = "OgsPolicyError";
  }
}

export class OgsNetworkError extends OgsError {
  constructor(message: string, cause?: unknown) {
    super({
      code: "OGS_NETWORK_ERROR",
      message,
      httpStatus: 0,
      cause,
    });
    this.name = "OgsNetworkError";
  }
}

export interface OgsStepUpRequiredErrorOptions {
  readonly challengeId: string;
  readonly scope: string;
  readonly allowedMethods: readonly StepUpMethod[];
  readonly expiresIn: number;
  readonly message?: string;
  readonly requestId?: string;
}

/**
 * Structured HTTP 428 STEP_UP_REQUIRED error returned when a sensitive account action
 * requires MFA step-up verification via POST /v1/auth/mfa/step-up/verify.
 */
export class OgsStepUpRequiredError extends OgsError {
  readonly challengeId: string;
  readonly scope: string;
  readonly allowedMethods: readonly StepUpMethod[];
  readonly expiresIn: number;

  constructor(options: OgsStepUpRequiredErrorOptions) {
    super({
      code: "STEP_UP_REQUIRED",
      message: options.message ?? "Step-up verification required for sensitive action.",
      httpStatus: 428,
      requestId: options.requestId,
    });
    this.name = "OgsStepUpRequiredError";
    this.challengeId = options.challengeId;
    this.scope = options.scope;
    this.allowedMethods = options.allowedMethods;
    this.expiresIn = options.expiresIn;
  }
}

export interface OgsCaptchaRequiredErrorOptions {
  readonly provider: string;
  readonly riskTier: string;
  readonly challenge?: AltchaChallenge;
  readonly message?: string;
  readonly requestId?: string;
}

/**
 * Structured HTTP 403 CAPTCHA_REQUIRED error carrying adaptive provider, risk tier,
 * and optional self-hosted ALTCHA PoW challenge.
 */
export class OgsCaptchaRequiredError extends OgsError {
  readonly provider: string;
  readonly riskTier: string;
  readonly challenge?: AltchaChallenge;

  constructor(options: OgsCaptchaRequiredErrorOptions) {
    super({
      code: "CAPTCHA_REQUIRED",
      message: options.message ?? "CAPTCHA verification required.",
      httpStatus: 403,
      requestId: options.requestId,
    });
    this.name = "OgsCaptchaRequiredError";
    this.provider = options.provider;
    this.riskTier = options.riskTier;
    this.challenge = options.challenge;
  }
}

export interface OgsSaveRevisionConflictErrorOptions {
  readonly current?: CloudSaveSlot;
  readonly message?: string;
  readonly requestId?: string;
}

/**
 * Structured HTTP 409 SAVE_REVISION_CONFLICT error carrying the authoritative
 * current server CloudSaveSlot so games can cleanly merge and retry.
 */
export class OgsSaveRevisionConflictError extends OgsError {
  readonly current?: CloudSaveSlot;

  constructor(options: OgsSaveRevisionConflictErrorOptions) {
    super({
      code: "SAVE_REVISION_CONFLICT",
      message:
        options.message ??
        "Cloud save expected_revision does not match current server revision.",
      httpStatus: 409,
      requestId: options.requestId,
    });
    this.name = "OgsSaveRevisionConflictError";
    this.current = options.current;
  }
}

function asNonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value : undefined;
}

function parseAltchaChallenge(raw: unknown): AltchaChallenge | undefined {
  if (raw === null || typeof raw !== "object") {
    return undefined;
  }
  const rec = raw as Record<string, unknown>;
  const algorithm = asNonEmptyString(rec.algorithm);
  const challenge = asNonEmptyString(rec.challenge);
  const salt = asNonEmptyString(rec.salt);
  const signature = asNonEmptyString(rec.signature);
  const maxnumber = typeof rec.maxnumber === "number" ? rec.maxnumber : undefined;
  if (algorithm !== "SHA-256" || !challenge || !salt || !signature || maxnumber === undefined) {
    return undefined;
  }
  return {
    algorithm: "SHA-256",
    challenge,
    salt,
    maxnumber,
    signature,
    risk_tier: asNonEmptyString(rec.risk_tier) as AltchaChallenge["risk_tier"],
    expires_at: typeof rec.expires_at === "number" ? rec.expires_at : undefined,
  };
}

/**
 * Extracts the exact raw JSON value substring of a top-level object member without
 * running `JSON.parse` on the value, preserving integers > 2^53 byte-for-byte.
 */
export function extractJsonObjectFieldRaw(jsonText: string, fieldName: string): string | undefined {
  if (!jsonText || !fieldName) {
    return undefined;
  }
  const len = jsonText.length;
  let i = 0;

  const skipWs = (): void => {
    while (i < len) {
      const ch = jsonText.charCodeAt(i);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        i += 1;
      } else {
        break;
      }
    }
  };

  const readString = (): string | undefined => {
    if (i >= len || jsonText.charCodeAt(i) !== 34) {
      return undefined;
    }
    const start = i;
    i += 1;
    while (i < len) {
      const ch = jsonText.charCodeAt(i);
      if (ch === 92) {
        i += 2;
      } else if (ch === 34) {
        i += 1;
        try {
          return JSON.parse(jsonText.slice(start, i)) as string;
        } catch {
          return undefined;
        }
      } else {
        i += 1;
      }
    }
    return undefined;
  };

  const skipValue = (): number => {
    skipWs();
    if (i >= len) {
      return -1;
    }
    const ch = jsonText.charCodeAt(i);
    if (ch === 34) {
      i += 1;
      while (i < len) {
        const c = jsonText.charCodeAt(i);
        if (c === 92) {
          i += 2;
        } else if (c === 34) {
          i += 1;
          return i;
        } else {
          i += 1;
        }
      }
      return -1;
    }
    if (ch === 123 || ch === 91) {
      let depth = 0;
      let inStr = false;
      while (i < len) {
        const c = jsonText.charCodeAt(i);
        if (inStr) {
          if (c === 92) {
            i += 2;
            continue;
          }
          if (c === 34) {
            inStr = false;
          }
        } else {
          if (c === 34) {
            inStr = true;
          } else if (c === 123 || c === 91) {
            depth += 1;
          } else if (c === 125 || c === 93) {
            depth -= 1;
            if (depth === 0) {
              i += 1;
              return i;
            }
          }
        }
        i += 1;
      }
      return -1;
    }
    while (i < len) {
      const c = jsonText.charCodeAt(i);
      if (c === 44 || c === 125 || c === 93 || c === 32 || c === 9 || c === 10 || c === 13) {
        break;
      }
      i += 1;
    }
    return i;
  };

  skipWs();
  if (i >= len || jsonText.charCodeAt(i) !== 123) {
    return undefined;
  }
  i += 1;
  while (i < len) {
    skipWs();
    if (i >= len) return undefined;
    if (jsonText.charCodeAt(i) === 125) return undefined;
    const key = readString();
    if (key === undefined) return undefined;
    skipWs();
    if (i >= len || jsonText.charCodeAt(i) !== 58) return undefined;
    i += 1;
    skipWs();
    const valStart = i;
    const valEnd = skipValue();
    if (valEnd < 0) return undefined;
    if (key === fieldName) {
      return jsonText.slice(valStart, valEnd);
    }
    skipWs();
    if (i < len && jsonText.charCodeAt(i) === 44) {
      i += 1;
    } else if (i < len && jsonText.charCodeAt(i) === 125) {
      return undefined;
    } else {
      return undefined;
    }
  }
  return undefined;
}

function parseCloudSaveSlot(raw: unknown, rawSlotText?: string): CloudSaveSlot | undefined {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const rec = raw as Record<string, unknown>;
  const slotKey = asNonEmptyString(rec.slot_key);
  const revision = typeof rec.revision === "number" ? rec.revision : undefined;
  const payloadSha256 = asNonEmptyString(rec.payload_sha256);
  const sizeBytes = typeof rec.size_bytes === "number" ? rec.size_bytes : undefined;
  const updatedAt = asNonEmptyString(rec.updated_at);
  const payload =
    rec.payload !== null && typeof rec.payload === "object" && !Array.isArray(rec.payload)
      ? (rec.payload as Readonly<Record<string, unknown>>)
      : undefined;
  if (
    !slotKey ||
    revision === undefined ||
    !payload ||
    !payloadSha256 ||
    sizeBytes === undefined ||
    !updatedAt
  ) {
    return undefined;
  }
  const rawPayloadJson = rawSlotText ? extractJsonObjectFieldRaw(rawSlotText, "payload") : undefined;
  return {
    slot_key: slotKey,
    revision,
    payload,
    ...(rawPayloadJson !== undefined ? { rawPayloadJson } : {}),
    payload_sha256: payloadSha256,
    size_bytes: sizeBytes,
    updated_at: updatedAt,
  };
}

export function parseApiError(
  httpStatus: number,
  body: unknown,
  fallbackRequestId?: string,
  rawText?: string,
): OgsError {
  if (body !== null && typeof body === "object") {
    const rec = body as Record<string, unknown>;
    const type = asNonEmptyString(rec.type);
    const title = asNonEmptyString(rec.title);
    const detail = asNonEmptyString(rec.detail);
    const instance = asNonEmptyString(rec.instance);
    const code =
      asNonEmptyString(rec.code) ??
      (type ? type.split("/").filter(Boolean).pop()?.toUpperCase() : undefined) ??
      `HTTP_${httpStatus}`;
    const message =
      asNonEmptyString(rec.message) ??
      detail ??
      title ??
      `OGS API request failed with HTTP ${httpStatus}`;
    const requestId =
      asNonEmptyString(rec.request_id) ??
      asNonEmptyString(rec.requestId) ??
      fallbackRequestId;

    if (httpStatus === 409 && code === "SAVE_REVISION_CONFLICT") {
      const rawCurrent = rawText ? extractJsonObjectFieldRaw(rawText, "current") : undefined;
      return new OgsSaveRevisionConflictError({
        current: parseCloudSaveSlot(rec.current, rawCurrent),
        message,
        requestId,
      });
    }

    if (httpStatus === 428 || code === "STEP_UP_REQUIRED") {
      const challengeId = asNonEmptyString(rec.challenge_id) ?? "";
      const scope = asNonEmptyString(rec.scope) ?? "";
      const rawMethods = Array.isArray(rec.allowed_methods) ? rec.allowed_methods : [];
      const allowedMethods = rawMethods.filter(
        (m): m is StepUpMethod => m === "totp" || m === "recovery_code" || m === "passkey",
      );
      const expiresIn = typeof rec.expires_in === "number" ? rec.expires_in : 300;
      return new OgsStepUpRequiredError({
        challengeId,
        scope,
        allowedMethods,
        expiresIn,
        message,
        requestId,
      });
    }

    if (httpStatus === 403 && code === "CAPTCHA_REQUIRED") {
      return new OgsCaptchaRequiredError({
        provider: asNonEmptyString(rec.provider) ?? "altcha",
        riskTier: asNonEmptyString(rec.risk_tier) ?? "medium",
        challenge: parseAltchaChallenge(rec.challenge),
        message,
        requestId,
      });
    }

    return new OgsError({
      code,
      message,
      httpStatus,
      requestId,
      type,
      title,
      detail,
      instance,
    });
  }

  return new OgsError({
    code: `HTTP_${httpStatus}`,
    message:
      typeof body === "string" && body.trim().length > 0
        ? body
        : `OGS API request failed with HTTP ${httpStatus}`,
    httpStatus,
    requestId: fallbackRequestId,
  });
}
