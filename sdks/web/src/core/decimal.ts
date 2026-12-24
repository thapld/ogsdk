import type { DecimalAmount } from "./types.ts";
import { OgsValidationError } from "./errors.ts";

/**
 * Canonical money decimal string pattern from contracts/openapi/ogsdk-v1.yaml.
 * Enforces non-negative canonical decimal representation with at most 8 fractional digits.
 */
export const DECIMAL_AMOUNT_PATTERN = /^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$/;

export function isValidDecimalAmount(value: unknown): value is DecimalAmount {
  return typeof value === "string" && DECIMAL_AMOUNT_PATTERN.test(value);
}

export function assertDecimalAmount(
  value: unknown,
  fieldName = "amount",
): DecimalAmount {
  if (!isValidDecimalAmount(value)) {
    throw new OgsValidationError(
      `Invalid decimal string for '${fieldName}': expected canonical non-negative decimal string with scale <= 8.`,
    );
  }
  return value;
}
