import { OgsError } from "./errors.ts";
import type {
  OgsErrorReport,
  OgsTelemetryConfig,
  OgsTelemetryEvent,
} from "./types.ts";

const SENSITIVE_KEY_PATTERN =
  /(token|secret|password|passwd|otp|phone|email|authorization|cookie|credential|private_key|init_data|recovery_code|step_up|api_key|app_key|jwt|session|(?:^|[._-])ip(?:$|[._-])|(?:client|remote|user|source|src|peer)_?ip|ip_?addr(?:ess)?)/i;

const EVENT_NAME_PATTERN = /^[a-zA-Z0-9._:-]{1,64}$/;

const BEARER_OR_JWT_VALUE_PATTERN =
  /^(Bearer\s+.+|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})$/;

const PHONE_E164_VALUE_PATTERN = /^\+[1-9][0-9]{6,14}$/;

function containsNulByte(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || value === undefined) {
    return false;
  }
  if (typeof value === "string") {
    return value.indexOf("\0") !== -1;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      if (containsNulByte(value[i], depth + 1)) {
        return true;
      }
    }
    return false;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k.indexOf("\0") !== -1 || containsNulByte(v, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Recursively scrubs PII, secrets, bearer/JWT tokens, OTPs, and E.164 phone numbers
 * before any telemetry or error hook emits data.
 */
export function redactTelemetryValue(value: unknown, depth = 0): unknown {
  if (depth > 5 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    if (BEARER_OR_JWT_VALUE_PATTERN.test(value.trim()) || PHONE_E164_VALUE_PATTERN.test(value.trim())) {
      return "[REDACTED]";
    }
    return value.length > 256 ? `${value.slice(0, 256)}...` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 32).map((item) => redactTelemetryValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    const entries = Object.entries(value as Record<string, unknown>);
    for (let i = 0; i < entries.length; i++) {
      const [k, v] = entries[i];
      if (SENSITIVE_KEY_PATTERN.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactTelemetryValue(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

/**
 * Lightweight zero-PII telemetry client with bounded offline ring queue,
 * batching, automatic secret/token redaction, and structured error hooks.
 */
export class OgsTelemetryClient {
  private readonly appId: string;
  private readonly buildProfile: string;
  private readonly enabled: boolean;
  private readonly maxQueueSize: number;
  private readonly batchSize: number;
  private readonly onFlush?: (events: readonly OgsTelemetryEvent[]) => Promise<void> | void;
  private readonly errorListeners: Array<(report: OgsErrorReport) => void> = [];
  private readonly queue: OgsTelemetryEvent[] = [];

  constructor(appId: string, buildProfile: string, config?: OgsTelemetryConfig) {
    this.appId = appId;
    this.buildProfile = buildProfile;
    this.enabled = config?.enabled !== false;
    this.maxQueueSize = config?.maxQueueSize && config.maxQueueSize > 0 ? config.maxQueueSize : 200;
    this.batchSize = config?.batchSize && config.batchSize > 0 ? config.batchSize : 20;
    this.onFlush = config?.onFlush;
    if (config?.onError) {
      this.errorListeners.push(config.onError);
    }
  }

  track(event: string, props?: Readonly<Record<string, unknown>>): OgsTelemetryEvent | null {
    if (!this.enabled) {
      return null;
    }
    if (event.indexOf("\0") !== -1) {
      return null;
    }
    const cleanName = event.trim();
    if (!EVENT_NAME_PATTERN.test(cleanName)) {
      return null;
    }
    if (props && containsNulByte(props)) {
      return null;
    }
    const redactedProps = (props ? redactTelemetryValue(props) : {}) as Record<string, unknown>;
    try {
      const serialized = JSON.stringify(redactedProps);
      if (serialized.indexOf("\0") !== -1 || serialized.indexOf("\\u0000") !== -1) {
        return null;
      }
    } catch {
      return null;
    }
    const entry: OgsTelemetryEvent = {
      event: cleanName,
      timestamp_ms: Date.now(),
      app_id: this.appId,
      build_profile: this.buildProfile,
      props: redactedProps,
    };
    if (this.queue.length >= this.maxQueueSize) {
      this.queue.shift();
    }
    this.queue.push(entry);
    return entry;
  }

  pendingCount(): number {
    return this.queue.length;
  }

  peekQueue(): readonly OgsTelemetryEvent[] {
    return this.queue.slice();
  }

  takeBatch(maxCount = 50): OgsTelemetryEvent[] {
    if (this.queue.length === 0) {
      return [];
    }
    const cap = maxCount > 0 ? Math.min(maxCount, 50) : this.batchSize;
    return this.queue.splice(0, cap);
  }

  requeueFront(events: readonly OgsTelemetryEvent[]): void {
    for (let i = events.length - 1; i >= 0; i--) {
      if (this.queue.length < this.maxQueueSize) {
        this.queue.unshift(events[i]);
      }
    }
  }

  async flush(): Promise<readonly OgsTelemetryEvent[]> {
    if (this.queue.length === 0) {
      return [];
    }
    const batch = this.queue.splice(0, this.batchSize);
    if (this.onFlush) {
      try {
        await this.onFlush(batch);
      } catch {
        // Re-enqueue up to maxQueueSize on transient flush failure without unbounded growth.
        for (let i = batch.length - 1; i >= 0; i--) {
          if (this.queue.length < this.maxQueueSize) {
            this.queue.unshift(batch[i]);
          }
        }
        return [];
      }
    }
    return batch;
  }

  onError(listener: (report: OgsErrorReport) => void): () => void {
    this.errorListeners.push(listener);
    return () => {
      const idx = this.errorListeners.indexOf(listener);
      if (idx >= 0) {
        this.errorListeners.splice(idx, 1);
      }
    };
  }

  reportError(error: unknown, context?: Readonly<Record<string, unknown>>): OgsErrorReport {
    const code = error instanceof OgsError ? error.code : "OGS_UNEXPECTED_ERROR";
    const httpStatus = error instanceof OgsError ? error.httpStatus : 0;
    const rawMsg = error instanceof Error ? error.message : String(error ?? "Unknown error");
    const safeMsg = String(redactTelemetryValue(rawMsg));
    const safeCtx = context
      ? (redactTelemetryValue(context) as Readonly<Record<string, unknown>>)
      : undefined;

    const report: OgsErrorReport = {
      code,
      message: safeMsg,
      httpStatus,
      context: safeCtx,
      timestamp_ms: Date.now(),
    };
    this.track("sdk_error", {
      code,
      http_status: httpStatus,
      ...(safeCtx ?? {}),
    });
    for (let i = 0; i < this.errorListeners.length; i++) {
      try {
        this.errorListeners[i](report);
      } catch {
        // Never allow user error hook to crash SDK execution.
      }
    }
    return report;
  }
}
