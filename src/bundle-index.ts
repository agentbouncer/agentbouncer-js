//SDK/src/bundle-index.ts
import { createLocalJWKSet, type JSONWebKeySet } from "jose";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { canonicalSignatureAgent, type ThreatDeltaPayload } from "./contracts.js";
import { computeJwkThumbprintSync, loadPublicJwkVerifier } from "./jwk-crypto.js";
import { canonicalUcpOrigin } from "./ucp-resolver.js";

const WELL_KNOWN_DIRECTORY_SUFFIX = "/.well-known/http-message-signatures-directory";
const WELL_KNOWN_UCP_SUFFIXES = ["/.well-known/ucp.json", "/.well-known/ucp"];

export function normalizeCanonicalAgentUrl(value: string | null | undefined): string | null {
  if (!value) return null;

  let raw = value.trim();
  const dictMatch = /^[a-zA-Z0-9_.*-]+=\s*("[^"]+")(?:\s*;.*)?$/.exec(raw);
  if (dictMatch?.[1]) {
    raw = dictMatch[1];
  }

  try {
    let canonical = canonicalSignatureAgent(raw);
    const lower = canonical.toLowerCase();
    if (lower.endsWith(WELL_KNOWN_DIRECTORY_SUFFIX)) {
      canonical = canonical.slice(0, -WELL_KNOWN_DIRECTORY_SUFFIX.length) || canonical;
    } else {
      for (const suffix of WELL_KNOWN_UCP_SUFFIXES) {
        if (lower.endsWith(suffix)) {
          canonical = canonical.slice(0, -suffix.length) || canonical;
          break;
        }
      }
    }

    const parsed = new URL(canonical);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) {
      return null;
    }

    return canonical;
  } catch {
    return null;
  }
}

export type IndexedProviderEntry = {
  provider: AgentBouncerPolicyBundle["providers"][number];
  key: AgentBouncerPolicyBundle["providers"][number]["keys"][number];
  jwkThumbprint: string;
  getVerifier: (expectedAlg?: string | null) => ReturnType<typeof loadPublicJwkVerifier>;
};

export type IndexedProjectKeyEntry = {
  projectKey: AgentBouncerPolicyBundle["projectKeys"][number];
  normalizedAgent: string;
  jwkThumbprint: string;
  getVerifier: (expectedAlg?: string | null) => ReturnType<typeof loadPublicJwkVerifier>;
};

function makeCachedVerifierLoader(jwk: Record<string, unknown>) {
  const byAlg = new Map<string, ReturnType<typeof loadPublicJwkVerifier>>();
  return (expectedAlg?: string | null) => {
    const cacheKey = expectedAlg ?? "__default__";
    let v = byAlg.get(cacheKey);
    if (!v) {
      v = loadPublicJwkVerifier(jwk, expectedAlg);
      byAlg.set(cacheKey, v);
    }
    return v;
  };
}

export class CompiledBundleIndex {
  private readonly projectKeyByLocator = new Map<string, IndexedProjectKeyEntry>();
  private readonly projectKeyByKid = new Map<string, IndexedProjectKeyEntry>();
  private readonly providerKeyByExactLocator = new Map<string, IndexedProviderEntry>();
  private readonly providerKeyByOriginLocator = new Map<string, IndexedProviderEntry>();
  private readonly passportJwksByIssuer = new Map<
    string,
    {
      issuerConfig: AgentBouncerPolicyBundle["passportIssuers"][number];
      jwksResolver: ReturnType<typeof createLocalJWKSet>;
    }
  >();
  private readonly oauthJwksByIssuer = new Map<
    string,
    {
      issuerConfig: AgentBouncerPolicyBundle["oauthIssuers"][number];
      jwksResolver: ReturnType<typeof createLocalJWKSet>;
    }
  >();

  private revokedLocators = new Set<string>();
  private sanctionedPrincipals = new Map<
    string,
    { action: "BLOCK" | "QUARANTINE"; abuseScore: number; expiresAtMs: number | null }
  >();
  private revokedMandates = new Set<string>();

  constructor(bundle: AgentBouncerPolicyBundle) {
    for (const pk of bundle.projectKeys) {
      const normAgent = normalizeCanonicalAgentUrl(pk.signatureAgent);
      if (!normAgent) continue;
      const jwkRec = pk.publicJwk as unknown as Record<string, unknown>;
      const entry: IndexedProjectKeyEntry = {
        projectKey: pk,
        normalizedAgent: normAgent,
        jwkThumbprint: computeJwkThumbprintSync(jwkRec),
        getVerifier: makeCachedVerifierLoader(jwkRec),
      };
      this.projectKeyByLocator.set(`${normAgent}\0${pk.kid}`, entry);
      if (!this.projectKeyByKid.has(pk.kid)) {
        this.projectKeyByKid.set(pk.kid, entry);
      }
    }

    for (const provider of bundle.providers) {
      const normAgent = normalizeCanonicalAgentUrl(provider.signatureAgent);
      if (!normAgent) continue;
      const ucpOrigin = canonicalUcpOrigin(normAgent);

      for (const key of provider.keys) {
        const jwkRec = key.jwk as unknown as Record<string, unknown>;
        const entry: IndexedProviderEntry = {
          provider,
          key,
          jwkThumbprint: computeJwkThumbprintSync(jwkRec),
          getVerifier: makeCachedVerifierLoader(jwkRec),
        };
        const exactLocator = `${normAgent}\0${key.kid}`;
        if (!this.providerKeyByExactLocator.has(exactLocator)) {
          this.providerKeyByExactLocator.set(exactLocator, entry);
        }
        if (ucpOrigin) {
          const originLocator = `${ucpOrigin}\0${key.kid}`;
          if (!this.providerKeyByOriginLocator.has(originLocator)) {
            this.providerKeyByOriginLocator.set(originLocator, entry);
          }
        }
      }
    }

    for (const pi of bundle.passportIssuers ?? []) {
      this.passportJwksByIssuer.set(pi.issuer, {
        issuerConfig: pi,
        jwksResolver: createLocalJWKSet(pi.jwks as JSONWebKeySet),
      });
    }

    for (const oi of bundle.oauthIssuers ?? []) {
      this.oauthJwksByIssuer.set(oi.issuer, {
        issuerConfig: oi,
        jwksResolver: createLocalJWKSet(oi.jwks as JSONWebKeySet),
      });
    }

    if (bundle.threatDelta) {
      this.applyThreatDelta(bundle.threatDelta);
    }
  }

  applyThreatDelta(delta: ThreatDeltaPayload) {
    this.revokedLocators = new Set(delta.revokedKeyLocators);
    this.revokedMandates = new Set(delta.revokedMandateIds);
    this.sanctionedPrincipals = new Map();
    for (const sp of delta.sanctionedPrincipals) {
      this.sanctionedPrincipals.set(sp.anchorId, {
        action: sp.action,
        abuseScore: sp.abuseScore,
        expiresAtMs: sp.expiresAt ? Date.parse(sp.expiresAt) : null,
      });
    }
  }

  findProjectKey(normalizedAgent: string | null, kid: string): IndexedProjectKeyEntry | null {
    if (!normalizedAgent) return null;
    return this.projectKeyByLocator.get(`${normalizedAgent}\0${kid}`) ?? null;
  }

  findAnyProjectKeyByKid(kid: string): IndexedProjectKeyEntry | null {
    return this.projectKeyByKid.get(kid) ?? null;
  }

  findProviderKey(candidates: readonly string[], kid: string, allowOriginMatch: boolean): IndexedProviderEntry | null {
    for (const agent of candidates) {
      const exact = this.providerKeyByExactLocator.get(`${agent}\0${kid}`);
      if (exact) return exact;
    }
    if (allowOriginMatch) {
      for (const agent of candidates) {
        const byOrigin = this.providerKeyByOriginLocator.get(`${agent}\0${kid}`);
        if (byOrigin) return byOrigin;
      }
    }
    return null;
  }

  getPassportIssuer(issuer: string) {
    return this.passportJwksByIssuer.get(issuer) ?? null;
  }

  getOAuthIssuer(issuer: string) {
    return this.oauthJwksByIssuer.get(issuer) ?? null;
  }

  isKeyRevoked(canonicalAgent: string, kid: string): boolean {
    return this.revokedLocators.has(`${canonicalAgent}\0${kid}`);
  }

  getPrincipalSanction(anchorId: string | null | undefined, nowMs = Date.now()) {
    if (!anchorId) return null;
    const entry = this.sanctionedPrincipals.get(anchorId);
    if (!entry) return null;
    if (entry.expiresAtMs !== null && entry.expiresAtMs <= nowMs) {
      return null;
    }
    return entry;
  }

  isMandateRevoked(mandateId: string | null | undefined): boolean {
    if (!mandateId) return false;
    return this.revokedMandates.has(mandateId);
  }
}

const bundleIndexCache = new WeakMap<object, CompiledBundleIndex>();

export function getCompiledBundleIndex(bundle: AgentBouncerPolicyBundle): CompiledBundleIndex {
  let compiled = bundleIndexCache.get(bundle);
  if (!compiled) {
    compiled = new CompiledBundleIndex(bundle);
    bundleIndexCache.set(bundle, compiled);
  }
  return compiled;
}