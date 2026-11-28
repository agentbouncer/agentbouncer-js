// SDK/src/replay-store.ts
export interface AgentBouncerReplayStore {
  consume(digest: string, expiresAt: Date): Promise<boolean>;
}

export class MemoryReplayStore implements AgentBouncerReplayStore {
  private readonly values = new Map<string, number>();
  private operations = 0;

  constructor(private readonly maxEntries = 100_000) {}

  async consume(digest: string, expiresAt: Date): Promise<boolean> {
    const now = Date.now();
    const expMs = expiresAt.getTime();
    if (!Number.isFinite(expMs) || expMs <= now) {
      return false;
    }

    const existing = this.values.get(digest);
    if (existing !== undefined && existing > now) {
      return false;
    }

    this.operations += 1;
    if (this.operations >= 500 || this.values.size >= this.maxEntries) {
      this.operations = 0;
      this.cleanup(now);
    }

    if (this.values.size >= this.maxEntries && !this.values.has(digest)) {
      return false;
    }

    this.values.set(digest, expMs);
    return true;
  }

  private cleanup(now: number) {
    for (const [digest, expiresAt] of this.values) {
      if (expiresAt <= now) {
        this.values.delete(digest);
      }
    }
  }
}