import type { OgsSession, OgsSessionStore } from "./types.ts";

/**
 * In-memory session store that never exposes bearer tokens when serialized for diagnostics.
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
