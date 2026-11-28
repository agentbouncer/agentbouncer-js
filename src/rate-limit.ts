// SDK/src/rate-limit.ts
import { isIP } from "node:net";

export type RateLimitDecision = {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
};

export interface AgentBouncerRateLimitStore {
  consume(key: string, limit: number, windowMs: number): Promise<RateLimitDecision>;
}

type Bucket = {
  count: number;
  resetAt: number;
};

export class MemoryRateLimitStore implements AgentBouncerRateLimitStore {
  private readonly buckets = new Map<string, Bucket>();

  constructor(private readonly maxKeys = 50_000) {}

  async consume(key: string, limit: number, windowMs: number): Promise<RateLimitDecision> {
    const now = Date.now();
    const existing = this.buckets.get(key);

    if (!existing || existing.resetAt <= now) {
      if (this.buckets.size >= this.maxKeys) {
        this.evict(now);
      }

      const resetAt = now + windowMs;
      this.buckets.set(key, { count: 1, resetAt });

      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - 1),
        retryAfterSeconds: Math.max(1, Math.ceil(windowMs / 1000)),
      };
    }

    if (existing.count >= limit) {
      return {
        allowed: false,
        limit,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
      };
    }

    existing.count += 1;

    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - existing.count),
      retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
    };
  }

  private evict(now: number) {
    for (const [k, bucket] of this.buckets) {
      if (bucket.resetAt <= now) {
        this.buckets.delete(k);
      }
    }

    while (this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }
}

function normalizeValidIp(raw: string | undefined | null): string | null {
  if (!raw) return null;
  let candidate = raw.trim();
  if (!candidate || candidate.length > 128) return null;
  if (candidate.startsWith("[")) {
    const endBracket = candidate.indexOf("]");
    if (endBracket > 1) {
      candidate = candidate.slice(1, endBracket);
    }
  } else if (candidate.includes(".") && candidate.split(":").length === 2) {
    candidate = candidate.split(":")[0]!;
  }
  if (candidate.toLowerCase().startsWith("::ffff:")) {
    const v4 = candidate.slice(7);
    if (isIP(v4) === 4) return v4;
  }

  return isIP(candidate) !== 0 ? candidate.toLowerCase() : null;
}

export function extractClientIp(
  headers: Headers,
  customIpHeader?: string,
  trustStandardProxyHeaders = false,
): string | null {
  if (customIpHeader) {
    const custom = normalizeValidIp(headers.get(customIpHeader)?.split(",")[0]);
    if (custom) return custom;
    return null;
  }

  if (!trustStandardProxyHeaders) {
    return null;
  }

  const cfIp = normalizeValidIp(headers.get("cf-connecting-ip"));
  if (cfIp) return cfIp;

  const realIp = normalizeValidIp(headers.get("x-real-ip"));
  if (realIp) return realIp;

  const forwarded = headers.get("x-forwarded-for");
  if (forwarded) {
    const first = normalizeValidIp(forwarded.split(",")[0]);
    if (first) return first;
  }

  return null;
}