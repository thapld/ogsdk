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

function asNonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value : undefined;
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
