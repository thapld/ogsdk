import type { AltchaChallenge, StepUpMethod } from "./types.ts";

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

export function parseApiError(
  httpStatus: number,
  body: unknown,
  fallbackRequestId?: string,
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
