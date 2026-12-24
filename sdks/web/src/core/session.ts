import type { OgsSession, OgsSessionStore } from "./types.ts";

/**
 * Default monotonic clock reading milliseconds without relying on wall-clock Date.now().
 * Uses performance.now() whenever available so JWT/access-token expiry is immune to system clock jumps.
 */
export function defaultMonotonicNowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

/**
 * Strict in-memory session store that NEVER touches localStorage or sessionStorage
 * and never exposes bearer/refresh tokens when serialized for diagnostics.
 */
export class InMemorySessionStore implements OgsSessionStore {
  private current: OgsSession | null = null;

  get(): OgsSession | null {
    return this.current;
  }

  set(session: OgsSession): void {
    this.current = Object.freeze({ ...session });
  }

  clear(): void {
    this.current = null;
  }

  toJSON(): Record<string, unknown> {
    if (!this.current) {
      return { authenticated: false };
    }
    return {
      authenticated: true,
      openid: this.current.openid,
      token_type: this.current.token_type,
      expires_in: this.current.expires_in,
    };
  }
}

/**
 * Tracks monotonic access-token expiration and server-time clock skew from X-OGS-Server-Time.
 * Never compares Date.now() against JWT exp.
 */
export class MonotonicSessionClock {
  private readonly nowMs: () => number;
  private expiresAtMonotonicMs: number | null = null;
  private lastServerUnixSec: number | null = null;
  private lastServerObservedMonotonicMs: number | null = null;

  constructor(nowMs: () => number = defaultMonotonicNowMs) {
    this.nowMs = nowMs;
  }

  recordSessionIssued(expiresInSeconds: number): void {
    const safeSec = Number.isFinite(expiresInSeconds) && expiresInSeconds > 0 ? expiresInSeconds : 0;
    this.expiresAtMonotonicMs = this.nowMs() + safeSec * 1000;
  }

  clearSession(): void {
    this.expiresAtMonotonicMs = null;
  }

  remainingSeconds(): number | null {
    if (this.expiresAtMonotonicMs === null) {
      return null;
    }
    return (this.expiresAtMonotonicMs - this.nowMs()) / 1000;
  }

  isExpiringSoon(thresholdSeconds = 60): boolean {
    const remaining = this.remainingSeconds();
    if (remaining === null) {
      return false;
    }
    return remaining <= thresholdSeconds;
  }

  observeServerTimeHeader(headerValue: string | null | undefined): void {
    if (!headerValue) {
      return;
    }
    const parsed = Number.parseInt(headerValue.trim(), 10);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      return;
    }
    this.lastServerUnixSec = parsed;
    this.lastServerObservedMonotonicMs = this.nowMs();
  }

  /**
   * Returns current Unix epoch seconds compensated using X-OGS-Server-Time and monotonic elapsed time.
   */
  estimatedServerUnixSec(): number {
    if (this.lastServerUnixSec !== null && this.lastServerObservedMonotonicMs !== null) {
      const elapsedSec = Math.max(0, (this.nowMs() - this.lastServerObservedMonotonicMs) / 1000);
      return Math.floor(this.lastServerUnixSec + elapsedSec);
    }
    return Math.floor(Date.now() / 1000);
  }

  /**
   * Returns estimated clock skew (server - local) in seconds when X-OGS-Server-Time has been observed.
   */
  estimatedClockSkewSec(): number | null {
    if (this.lastServerUnixSec === null || this.lastServerObservedMonotonicMs === null) {
      return null;
    }
    const localUnix = Date.now() / 1000;
    return Math.round(this.estimatedServerUnixSec() - localUnix);
  }
}

interface NavigatorLocksLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

interface BroadcastChannelLike {
  postMessage(message: unknown): void;
  addEventListener?(type: string, listener: (ev: { data: unknown }) => void): void;
  close?(): void;
}

interface BroadcastMessage {
  readonly type: "REFRESH_COMPLETED" | "SESSION_CLEARED";
  readonly tabId: string;
  readonly openid?: string;
}

/**
 * Cross-tab single-flight refresh lock:
 * 1. Deduplicates concurrent refresh calls within the current tab via an in-flight Promise.
 * 2. Serializes refresh across browser tabs using navigator.locks.request('ogs_refresh:' + appId)
 *    when the Web Locks API is available.
 * 3. Falls back cleanly to in-memory Promise + BroadcastChannel signaling when Web Locks is absent.
 */
export class CrossTabRefreshCoordinator {
  private readonly lockName: string;
  private readonly tabId: string;
  private inFlight: Promise<OgsSession> | null = null;
  private channel: BroadcastChannelLike | null = null;
  private readonly onRemoteSessionCleared?: () => void;

  constructor(
    appId: string,
    options?: {
      readonly onRemoteSessionCleared?: () => void;
    },
  ) {
    this.lockName = `ogs_refresh:${appId}`;
    this.tabId = `tab_${Math.random().toString(36).slice(2)}_${Date.now()}`;
    this.onRemoteSessionCleared = options?.onRemoteSessionCleared;

    if (typeof BroadcastChannel !== "undefined") {
      try {
        const ch = new BroadcastChannel(this.lockName) as unknown as BroadcastChannelLike & {
          unref?: () => void;
        };
        ch.unref?.();
        ch.addEventListener?.("message", (ev) => {
          const msg = ev.data as Partial<BroadcastMessage> | null;
          if (!msg || msg.tabId === this.tabId) {
            return;
          }
          if (msg.type === "SESSION_CLEARED") {
            this.onRemoteSessionCleared?.();
          }
        });
        this.channel = ch;
      } catch {
        this.channel = null;
      }
    }
  }

  runSingleFlight(task: () => Promise<OgsSession>): Promise<OgsSession> {
    if (this.inFlight) {
      return this.inFlight;
    }

    const execute = async (): Promise<OgsSession> => {
      const locks = this.getWebLocks();
      const result = locks
        ? await locks.request(this.lockName, () => task())
        : await task();
      this.broadcast({ type: "REFRESH_COMPLETED", tabId: this.tabId, openid: result.openid });
      return result;
    };

    const promise = execute().finally(() => {
      if (this.inFlight === promise) {
        this.inFlight = null;
      }
    });
    this.inFlight = promise;
    return promise;
  }

  notifySessionCleared(): void {
    this.broadcast({ type: "SESSION_CLEARED", tabId: this.tabId });
  }

  dispose(): void {
    try {
      this.channel?.close?.();
    } catch {
      // Ignore channel close errors in restricted environments.
    }
    this.channel = null;
  }

  private broadcast(msg: BroadcastMessage): void {
    try {
      this.channel?.postMessage(msg);
    } catch {
      // Ignore broadcast errors when channel is unavailable.
    }
  }

  private getWebLocks(): NavigatorLocksLike | null {
    if (typeof navigator === "undefined") {
      return null;
    }
    const nav = navigator as unknown as { locks?: NavigatorLocksLike };
    if (nav.locks && typeof nav.locks.request === "function") {
      return nav.locks;
    }
    return null;
  }
}
