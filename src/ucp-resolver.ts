import { isIP } from "node:net";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { PublicJwkSchema } from "./contracts.js";
import { computeJwkThumbprintSync } from "./jwk-crypto.js";
import { readLimitedJson } from "./read-limited-json.js";
import type { UcpVerificationOptions } from "./types.js";

const DEFAULT_TRUSTED_UCP_DOMAINS = ["ucp.goog", "www.google.com"];
const MIN_CACHE_TTL_MS = 60_000;
const DEFAULT_MAX_CACHE_TTL_MS = 86_400_000; // 24h per Google UCP spec
const MAX_CACHED_PROFILES = 500;

type CachedUcpProfile = {
  provider: AgentBouncerPolicyBundle["providers"][number];
  expiresAtMs: number;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Extract profile="https://..." from RFC 8941 UCP-Agent dictionary header
 * (e.g. `profile="https://ucp.goog/profiles/2026-04-08/ucp.json"`).
 */
export function parseUcpAgentHeader(rawValue: string | null | undefined): string | null {
  if (!rawValue) return null;
  const trimmed = rawValue.trim();
  if (!trimmed || trimmed.length > 2048) return null;

  let extracted: string | null = null;

  // Match RFC 8941 dictionary member: profile="https://..."
  const profileMatch = /(?:^|,)\s*profile\s*=\s*"([^"\\]+)"/i.exec(trimmed);
  if (profileMatch?.[1]) {
    extracted = profileMatch[1].trim();
  } else if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length > 2) {
    extracted = trimmed.slice(1, -1).trim();
  } else if (trimmed.startsWith("https://") && !trimmed.includes(" ") && !trimmed.includes(";")) {
    extracted = trimmed;
  }

  if (!extracted) return null;

  try {
    const parsed = new URL(extracted);
    if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password || parsed.hash) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function canonicalUcpOrigin(profileUrl: string): string | null {
  try {
    const parsed = new URL(profileUrl);
    if (parsed.protocol !== "https:" || !parsed.hostname) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function isGoogleUcpHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "ucp.goog" || h.endsWith(".ucp.goog") || h === "www.google.com" || h === "google.com";
}

export function isSafePublicHostname(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !clean ||
    clean === "localhost" ||
    clean.endsWith(".localhost") ||
    clean.endsWith(".local") ||
    clean.endsWith(".internal") ||
    clean.endsWith(".arpa")
  ) {
    return false;
  }

  const ipVersion = isIP(clean);
  if (ipVersion === 4) {
    const parts = clean.split(".").map((n) => Number(n));
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    ) {
      return false;
    }
    return true;
  }

  if (ipVersion === 6) {
    if (
      clean === "::1" ||
      clean === "::" ||
      clean.startsWith("fc") ||
      clean.startsWith("fd") ||
      clean.startsWith("fe8") ||
      clean.startsWith("fe9") ||
      clean.startsWith("fea") ||
      clean.startsWith("feb") ||
      clean.startsWith("::ffff:")
    ) {
      return false;
    }
  }

  return clean.includes(".");
}

function matchesDomainAllowlist(hostname: string, allowedDomains: readonly string[]): boolean {
  const h = hostname.toLowerCase();
  return allowedDomains.some((domain) => {
    const d = domain.toLowerCase().trim().replace(/^\.+/, "");
    return Boolean(d) && (h === d || h.endsWith(`.${d}`));
  });
}

function parseCacheControlMaxAgeMs(cacheControl: string | null, maxTtlMs: number): number {
  if (!cacheControl) {
    return Math.min(3_600_000, maxTtlMs);
  }
  const lower = cacheControl.toLowerCase();
  if (lower.includes("no-store")) {
    return MIN_CACHE_TTL_MS;
  }
  const match = /(?:^|,|\s)max-age\s*=\s*(\d+)/.exec(lower);
  if (!match?.[1]) {
    return Math.min(3_600_000, maxTtlMs);
  }
  const seconds = Number(match[1]);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    return MIN_CACHE_TTL_MS;
  }
  return Math.max(MIN_CACHE_TTL_MS, Math.min(seconds * 1000, maxTtlMs));
}

function extractKeysFromUcpDocument(doc: unknown): AgentBouncerPolicyBundle["providers"][number]["keys"] {
  if (!isRecord(doc)) return [];

  // UCP 2026-08-25 uses root `keys[]`; Google ucp.goog & 2026-04-08 use `signing_keys[]`; JWKS uses `jwks.keys[]`
  const candidateArrays: unknown[][] = [];
  if (Array.isArray(doc.keys)) candidateArrays.push(doc.keys);
  if (Array.isArray(doc.signing_keys)) candidateArrays.push(doc.signing_keys);
  if (isRecord(doc.ucp) && Array.isArray(doc.ucp.signing_keys)) candidateArrays.push(doc.ucp.signing_keys);
  if (isRecord(doc.jwks) && Array.isArray(doc.jwks.keys)) candidateArrays.push(doc.jwks.keys);

  const parsedKeys: AgentBouncerPolicyBundle["providers"][number]["keys"] = [];
  const seenKids = new Set<string>();

  for (const arr of candidateArrays) {
    for (const rawKey of arr.slice(0, 100)) {
      if (!isRecord(rawKey) || rawKey.d !== undefined) continue;

      const base: Record<string, unknown> = { kty: rawKey.kty };
      if (rawKey.kty === "EC") {
        base.crv = rawKey.crv;
        base.x = rawKey.x;
        base.y = rawKey.y;
      } else if (rawKey.kty === "OKP") {
        base.crv = rawKey.crv;
        base.x = rawKey.x;
      } else if (rawKey.kty === "RSA") {
        base.n = rawKey.n;
        base.e = rawKey.e;
      } else {
        continue;
      }

      if (typeof rawKey.alg === "string") base.alg = rawKey.alg;
      if (rawKey.use === "sig") base.use = "sig";

      const validated = PublicJwkSchema.safeParse(base);
      if (!validated.success) continue;

      const jwkData = validated.data;
      let kid: string;
      try {
        kid =
          typeof rawKey.kid === "string" && rawKey.kid.trim()
            ? rawKey.kid.trim().slice(0, 200)
            : computeJwkThumbprintSync(jwkData as unknown as Record<string, unknown>);
      } catch {
        continue;
      }

      if (seenKids.has(kid)) continue;
      seenKids.add(kid);

      const defaultAlg =
        jwkData.kty === "OKP"
          ? "EdDSA"
          : jwkData.kty === "EC"
            ? jwkData.crv === "P-256"
              ? "ES256"
              : jwkData.crv === "P-384"
                ? "ES384"
                : "ES512"
            : "RS256";

      parsedKeys.push({
        kid,
        jwk: { ...jwkData, kid },
        alg: jwkData.alg ?? defaultAlg,
        notBefore: null,
        expiresAt: null,
      });
    }
  }

  return parsedKeys;
}

export class UcpProfileResolver {
  private readonly cache = new Map<string, CachedUcpProfile>();
  private readonly inflight = new Map<string, Promise<AgentBouncerPolicyBundle["providers"][number] | null>>();
  private readonly enabled: boolean;
  private readonly dynamicDiscovery: boolean;
  private readonly allowOpenDiscovery: boolean;
  private readonly trustedDomains: string[];
  private readonly maxCacheAgeMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options: { ucp?: UcpVerificationOptions; fetch: typeof globalThis.fetch }) {
    const cfg = options.ucp;
    this.enabled = cfg?.enabled ?? true;
    this.dynamicDiscovery = cfg?.dynamicKeyDiscovery ?? true;
    this.allowOpenDiscovery = cfg?.allowOpenDiscovery ?? false;
    this.trustedDomains = cfg?.trustedDomains ? [...cfg.trustedDomains] : [...DEFAULT_TRUSTED_UCP_DOMAINS];
    this.maxCacheAgeMs = Math.max(
      MIN_CACHE_TTL_MS,
      Math.min(cfg?.maxCacheAgeMs ?? DEFAULT_MAX_CACHE_TTL_MS, DEFAULT_MAX_CACHE_TTL_MS),
    );
    this.fetchImpl = options.fetch;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  async resolveProvider(
    profileUrl: string,
    requiredKid?: string,
  ): Promise<AgentBouncerPolicyBundle["providers"][number] | null> {
    if (!this.enabled || !this.dynamicDiscovery) {
      return null;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(profileUrl);
    } catch {
      return null;
    }

    if (parsedUrl.protocol !== "https:" || !isSafePublicHostname(parsedUrl.hostname)) {
      return null;
    }

    const isTrustedDomain = matchesDomainAllowlist(parsedUrl.hostname, this.trustedDomains);
    if (!isTrustedDomain && !this.allowOpenDiscovery) {
      return null;
    }

    const cacheKey = parsedUrl.toString();
    const now = Date.now();
    const cached = this.cache.get(cacheKey);

    if (cached && cached.expiresAtMs > now) {
      if (!requiredKid || cached.provider.keys.some((k) => k.kid === requiredKid)) {
        return cached.provider;
      }
      // If Google rotated keys and sent a new kid, allow re-fetch at most once per 60s
      if (cached.expiresAtMs - now > this.maxCacheAgeMs - MIN_CACHE_TTL_MS) {
        return cached.provider;
      }
    }

    const existingPromise = this.inflight.get(cacheKey);
    if (existingPromise) {
      return existingPromise;
    }

    const fetchPromise = this.fetchAndCache(parsedUrl, isTrustedDomain).finally(() => {
      this.inflight.delete(cacheKey);
    });
    this.inflight.set(cacheKey, fetchPromise);
    return fetchPromise;
  }

  private async fetchAndCache(
    parsedUrl: URL,
    isTrustedDomain: boolean,
  ): Promise<AgentBouncerPolicyBundle["providers"][number] | null> {
    try {
      const response = await this.fetchImpl(parsedUrl.toString(), {
        method: "GET",
        headers: {
          accept: "application/json, application/jwk-set+json",
        },
        redirect: "error",
        signal: AbortSignal.timeout(5_000),
      });

      if (!response.ok) {
        return null;
      }

      const doc = await readLimitedJson(response, 512 * 1024);
      const keys = extractKeysFromUcpDocument(doc);
      if (keys.length === 0) {
        return null;
      }

      const isGoogle = isGoogleUcpHost(parsedUrl.hostname);
      const hostSlug = parsedUrl.hostname.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-|-$/g, "");
      const provider: AgentBouncerPolicyBundle["providers"][number] = {
        id: isGoogle ? "prov_google_ucp" : `ucp:${parsedUrl.hostname.toLowerCase()}`,
        slug: isGoogle ? "google-ucp" : `ucp-${hostSlug}`.slice(0, 120),
        name: isGoogle ? "Google UCP" : `UCP Agent (${parsedUrl.hostname.toLowerCase()})`,
        kind: isGoogle ? "AGENT_PLATFORM" : "EXTERNAL_UCP_AGENT",
        tier: isTrustedDomain ? "TIER_1" : "TIER_2",
        status: isGoogle ? "RECOGNIZED" : "VERIFIED",
        isTrusted: true,
        trustScore: isTrustedDomain ? 95 : 78,
        abuseScore: 0,
        identityConfidence: isTrustedDomain ? 95 : 80,
        securityPosture: isTrustedDomain ? 95 : 80,
        signatureAgent: parsedUrl.origin.toLowerCase(),
        keys,
        passports: [
          {
            scheme: isGoogle ? "google_ucp" : "ucp",
            assertionType: "UCP_AGENT_PROFILE",
            issuer: parsedUrl.origin.toLowerCase(),
            status: "ACTIVE",
            subject: parsedUrl.toString(),
            score: isTrustedDomain ? 95 : 78,
            expiresAt: null,
          },
        ],
      };

      const ttlMs = parseCacheControlMaxAgeMs(response.headers.get("cache-control"), this.maxCacheAgeMs);
      if (this.cache.size >= MAX_CACHED_PROFILES) {
        const now = Date.now();
        for (const [k, v] of this.cache) {
          if (v.expiresAtMs <= now) this.cache.delete(k);
        }
        if (this.cache.size >= MAX_CACHED_PROFILES) {
          const oldest = this.cache.keys().next().value;
          if (oldest !== undefined) this.cache.delete(oldest);
        }
      }

      this.cache.set(parsedUrl.toString(), {
        provider,
        expiresAtMs: Date.now() + ttlMs,
      });

      return provider;
    } catch {
      return null;
    }
  }
}