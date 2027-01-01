// SDK/src/passports.ts
import { calculateJwkThumbprint, createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import type { JSONWebKeySet, JWK } from "jose";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { canonicalSignatureAgent } from "./contracts.js";
import type {
  AgentBouncerOAuthResult,
  AgentKitVerificationContext,
  AgentKitVerifier,
  AgentPassportEvidence,
  CustomPassportVerifier,
} from "./types.js";

const passportJwksCache = new WeakMap<object, ReturnType<typeof createLocalJWKSet>>();
const DEFAULT_AGENTKIT_ISSUED_AT_TTL_MS = 5 * 60 * 1000; // 5 minutes per @worldcoin/agentkit spec
const CLOCK_SKEW_MS = 30_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Supports raw JSON, standard Base64 (`btoa(JSON.stringify(...))` used by @worldcoin/agentkit >= 0.2.x),
 * and Base64URL encodings.
 */
function decodeAgentKitPayload(rawHeader: string): Record<string, unknown> | null {
  const trimmed = rawHeader.trim();
  if (!trimmed || trimmed.length > 16_384) {
    return null;
  }

  try {
    if (trimmed.startsWith("{")) {
      const parsed: unknown = JSON.parse(trimmed);
      return isRecord(parsed) ? parsed : null;
    }

    const normalizedB64 = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    const padLen = (4 - (normalizedB64.length % 4)) % 4;
    const decoded = Buffer.from(normalizedB64 + "=".repeat(padLen), "base64").toString("utf8");
    if (decoded.trim().startsWith("{")) {
      const parsed: unknown = JSON.parse(decoded);
      return isRecord(parsed) ? parsed : null;
    }
  } catch {
    return null;
  }

  return null;
}

async function inspectPortablePassportJwt(params: {
  rawHeader: string | null;
  bundle: AgentBouncerPolicyBundle;
  expectedHost: string;
  signatureAgent: string | null;
  signerJwkThumbprint: string | null;
}): Promise<AgentPassportEvidence | null> {
  const { rawHeader, bundle, expectedHost, signatureAgent, signerJwkThumbprint } = params;
  if (!rawHeader) {
    return null;
  }

  const token = rawHeader.trim().replace(/^Bearer\s+/i, "");
  if (!token || token.length > 16_384) {
    return {
      scheme: "portable_jwt_passport",
      assertionType: "PORTABLE_PASSPORT",
      source: "header",
      status: "invalid",
      issuer: "unknown",
      subject: null,
      score: 0,
      claims: { reason: "malformed_passport_header" },
    };
  }

  let issuerName: string;
  let unverifiedScheme = "portable_jwt_passport";

const FORBIDDEN_PASSPORT_TYPS = new Set([
    "agent-intent-mandate+jwt",
    "verifiable-intent+jwt",
    "verifiable-intent+sd-jwt",
    "txn-token+jwt",
    "transaction-token+jwt",
    "secevent+jwt",
    "agentbouncer-policy-bundle+jws",
    "agentbouncer-threat-delta+jws",
    "agentbouncer-receipt+jws",
  ]);

  try {
    const protectedHeader = decodeProtectedHeader(token);
    const normTyp =
      typeof protectedHeader.typ === "string"
        ? protectedHeader.typ.trim().toLowerCase().replace(/^application\//, "")
        : null;
    if (normTyp && FORBIDDEN_PASSPORT_TYPS.has(normTyp)) {
      throw new Error("forbidden_passport_typ");
    }
    const decoded = decodeJwt(token);
    if (typeof decoded.iss !== "string" || !decoded.iss) {
      throw new Error("missing_issuer");
    }
    if (isRecord(decoded.constraints) && decoded.passport_scheme === undefined) {
      throw new Error("mandate_token_rejected_as_passport");
    }
    issuerName = decoded.iss;
    if (typeof decoded.passport_scheme === "string" && decoded.passport_scheme.trim()) {
      unverifiedScheme = decoded.passport_scheme.trim().slice(0, 80);
    }
  } catch {
    return {
      scheme: "portable_jwt_passport",
      assertionType: "PORTABLE_PASSPORT",
      source: "header",
      status: "invalid",
      issuer: "unknown",
      subject: null,
      score: 0,
      claims: { reason: "malformed_passport_jwt" },
    };
  }

  const trustedIssuer = bundle.passportIssuers.find((item) => item.issuer === issuerName);
  if (!trustedIssuer || Date.parse(trustedIssuer.keysValidUntil) <= Date.now()) {
    return {
      scheme: unverifiedScheme,
      assertionType: "PORTABLE_PASSPORT",
      source: "header",
      status: "presented",
      issuer: issuerName.slice(0, 300),
      subject: null,
      score: null,
      claims: { reason: trustedIssuer ? "issuer_keys_expired" : "untrusted_passport_issuer" },
    };
  }

  try {
    let resolver = passportJwksCache.get(trustedIssuer);
    if (!resolver) {
      resolver = createLocalJWKSet(trustedIssuer.jwks as JSONWebKeySet);
      passportJwksCache.set(trustedIssuer, resolver);
    }

    const { payload } = await jwtVerify(token, resolver, {
      issuer: trustedIssuer.issuer,
      algorithms: trustedIssuer.algorithms,
      requiredClaims: ["iss", "sub", "exp"],
      clockTolerance: 30,
    });

    const hasPoPClaim =
      (isRecord(payload.cnf) && typeof payload.cnf.jkt === "string") ||
      typeof payload.sig_agent === "string";
    if (payload.aud) {
      const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
      const hostMatched = audiences.some(
        (aud) =>
          typeof aud === "string" &&
          (aud.toLowerCase() === expectedHost ||
            aud.toLowerCase() === `https://${expectedHost}` ||
            (hasPoPClaim && aud === "*")),
      );
      if (!hostMatched) {
        throw new Error("audience_mismatch");
      }
    } else if (!hasPoPClaim) {
      return {
        scheme: unverifiedScheme,
        assertionType: "PORTABLE_PASSPORT",
        source: "header",
        status: "invalid",
        issuer: trustedIssuer.issuer,
        subject: null,
        score: 0,
        claims: { reason: "unbound_passport_missing_audience" },
      };
    }

    const scheme =
      typeof payload.passport_scheme === "string" && trustedIssuer.schemes.includes(payload.passport_scheme)
        ? payload.passport_scheme
        : trustedIssuer.schemes[0]!;

    const cnf = isRecord(payload.cnf) ? payload.cnf : null;
    if (typeof cnf?.jkt === "string") {
      if (!signerJwkThumbprint || cnf.jkt !== signerJwkThumbprint) {
        return {
          scheme,
          assertionType: "PORTABLE_PASSPORT",
          source: "header",
          status: "invalid",
          issuer: trustedIssuer.issuer,
          subject: typeof payload.sub === "string" ? payload.sub.slice(0, 300) : null,
          score: 0,
          claims: { reason: "cnf_jkt_mismatch" },
        };
      }
    }

    if (typeof payload.sig_agent === "string") {
      const expectedSigAgent = canonicalSignatureAgent(payload.sig_agent);
      if (!signatureAgent || canonicalSignatureAgent(signatureAgent) !== expectedSigAgent) {
        return {
          scheme,
          assertionType: "PORTABLE_PASSPORT",
          source: "header",
          status: "invalid",
          issuer: trustedIssuer.issuer,
          subject: typeof payload.sub === "string" ? payload.sub.slice(0, 300) : null,
          score: 0,
          claims: { reason: "signature_agent_mismatch" },
        };
      }
    }

    const rawScore = typeof payload.score === "number" ? Math.max(0, Math.min(100, Math.round(payload.score))) : 85;
    const humanId = typeof payload.human_id === "string" ? payload.human_id.slice(0, 300) : null;
    const assertionType =
      typeof payload.assertion_type === "string" ? payload.assertion_type.slice(0, 80) : "PORTABLE_PASSPORT";

    return {
      scheme,
      assertionType,
      source: "header",
      status: "verified",
      issuer: trustedIssuer.issuer,
      subject: typeof payload.sub === "string" ? payload.sub.slice(0, 300) : null,
      humanId,
      score: rawScore,
      claims: {
        popBound: hasPoPClaim,
      },
    };
  } catch {
    return {
      scheme: unverifiedScheme,
      assertionType: "PORTABLE_PASSPORT",
      source: "header",
      status: "invalid",
      issuer: trustedIssuer.issuer,
      subject: null,
      score: 0,
      claims: { reason: "passport_signature_invalid" },
    };
  }
}

async function inspectWorldAgentKitHeader(params: {
  rawHeader: string | null;
  url: string;
  method: string;
  verifier?: AgentKitVerifier;
}): Promise<AgentPassportEvidence | null> {
  const { rawHeader, url, method, verifier } = params;
  if (!rawHeader) {
    return null;
  }

  const parsed = decodeAgentKitPayload(rawHeader);
  if (!parsed && verifier) {
    return {
      scheme: "world_agentkit",
      assertionType: "HUMAN_BACKED_WALLET",
      source: "header",
      status: "invalid",
      issuer: "world-agentbook",
      subject: null,
      humanId: null,
      score: 0,
      claims: { reason: "malformed_agentkit_header" },
    };
  }

  const address = typeof parsed?.address === "string" ? parsed.address.trim().slice(0, 128) : null;
  const chainId =
    typeof parsed?.chainId === "string" || typeof parsed?.chainId === "number"
      ? String(parsed.chainId).slice(0, 64)
      : null;
  const signatureType = typeof parsed?.type === "string" ? parsed.type.trim().slice(0, 32) : null;
  const nonce = typeof parsed?.nonce === "string" ? parsed.nonce.trim().slice(0, 128) : null;
  const domain = typeof parsed?.domain === "string" ? parsed.domain.trim().slice(0, 255) : null;
  const uri = typeof parsed?.uri === "string" ? parsed.uri.trim().slice(0, 1024) : null;

  const issuedAt = typeof parsed?.issuedAt === "string" ? Date.parse(parsed.issuedAt) : null;
  const notBefore = typeof parsed?.notBefore === "string" ? Date.parse(parsed.notBefore) : null;
  const expirationTime = typeof parsed?.expirationTime === "string" ? Date.parse(parsed.expirationTime) : null;

  const parsedTarget = new URL(url);
  const expectedHost = parsedTarget.host.toLowerCase();
  const expectedHostname = parsedTarget.hostname.toLowerCase();

  if (domain && domain.toLowerCase() !== expectedHost && domain.toLowerCase() !== expectedHostname) {
    return {
      scheme: "world_agentkit",
      assertionType: "HUMAN_BACKED_WALLET",
      source: "header",
      status: "invalid",
      issuer: "world-agentbook",
      subject: address,
      humanId: null,
      score: 0,
      claims: { reason: "domain_mismatch", domain, expectedHost },
    };
  }

  if (uri) {
    let uriHost: string | null = null;
    try {
      uriHost = new URL(uri).host.toLowerCase();
    } catch {
      uriHost = null;
    }
    if (!uriHost || uriHost !== expectedHost) {
      return {
        scheme: "world_agentkit",
        assertionType: "HUMAN_BACKED_WALLET",
        source: "header",
        status: "invalid",
        issuer: "world-agentbook",
        subject: address,
        humanId: null,
        score: 0,
        claims: { reason: "uri_mismatch", uri, expectedHost },
      };
    }
  }

  const now = Date.now();

  if (issuedAt !== null) {
    if (!Number.isFinite(issuedAt) || issuedAt > now + CLOCK_SKEW_MS) {
      return {
        scheme: "world_agentkit",
        assertionType: "HUMAN_BACKED_WALLET",
        source: "header",
        status: "invalid",
        issuer: "world-agentbook",
        subject: address,
        humanId: null,
        score: 0,
        claims: { reason: "invalid_issued_at" },
      };
    }
    if (expirationTime === null && issuedAt <= now - (DEFAULT_AGENTKIT_ISSUED_AT_TTL_MS + CLOCK_SKEW_MS)) {
      return {
        scheme: "world_agentkit",
        assertionType: "HUMAN_BACKED_WALLET",
        source: "header",
        status: "invalid",
        issuer: "world-agentbook",
        subject: address,
        humanId: null,
        score: 0,
        claims: { reason: "expired" },
      };
    }
  }

  if (notBefore !== null && (!Number.isFinite(notBefore) || notBefore > now + CLOCK_SKEW_MS)) {
    return {
      scheme: "world_agentkit",
      assertionType: "HUMAN_BACKED_WALLET",
      source: "header",
      status: "invalid",
      issuer: "world-agentbook",
      subject: address,
      humanId: null,
      score: 0,
      claims: { reason: "not_yet_valid" },
    };
  }

  if (expirationTime !== null && (!Number.isFinite(expirationTime) || expirationTime <= now - CLOCK_SKEW_MS)) {
    return {
      scheme: "world_agentkit",
      assertionType: "HUMAN_BACKED_WALLET",
      source: "header",
      status: "invalid",
      issuer: "world-agentbook",
      subject: address,
      humanId: null,
      score: 0,
      claims: { reason: "expired" },
    };
  }

  const context: AgentKitVerificationContext = {
    url,
    method,
    parsedPayload: parsed,
    address,
    chainId,
    signatureType,
    nonce,
  };

  if (verifier) {
    try {
      const checked = await verifier(rawHeader, context);
      if (!checked.verified) {
        return {
          scheme: "world_agentkit",
          assertionType: "HUMAN_BACKED_WALLET",
          source: "header",
          status: "invalid",
          issuer: "world-agentbook",
          subject: checked.walletAddress ?? address,
          humanId: null,
          score: 0,
          claims: {
            reason: checked.reason ?? "verification_failed",
            chainId: checked.chainId ?? chainId,
            ...(signatureType ? { signatureType } : {}),
          },
        };
      }

      return {
        scheme: "world_agentkit",
        assertionType: "HUMAN_BACKED_WALLET",
        source: "header",
        status: "verified",
        issuer: "world-agentbook",
        subject: checked.walletAddress ?? address,
        humanId: checked.humanId ?? null,
        score: checked.humanId ? 90 : 70,
        claims: {
          chainId: checked.chainId ?? chainId,
          humanBacked: Boolean(checked.humanId),
          ...(signatureType ? { signatureType } : {}),
          ...(nonce ? { nonce } : {}),
        },
      };
    } catch {
      return {
        scheme: "world_agentkit",
        assertionType: "HUMAN_BACKED_WALLET",
        source: "header",
        status: "invalid",
        issuer: "world-agentbook",
        subject: address,
        humanId: null,
        score: 0,
        claims: { reason: "verifier_error" },
      };
    }
  }

  return {
    scheme: "world_agentkit",
    assertionType: "HUMAN_BACKED_WALLET",
    source: "header",
    status: "presented",
    issuer: "world-agentbook",
    subject: address,
    humanId: null,
    score: null,
    claims: {
      chainId,
      domain,
      ...(signatureType ? { signatureType } : {}),
      ...(nonce ? { nonce } : {}),
    },
  };
}

export async function resolveRequestPassports(params: {
  bundle: AgentBouncerPolicyBundle;
  provider: AgentBouncerPolicyBundle["providers"][number] | null;
  signatureAgent: string | null;
  signatureProtocol?: "web-bot-auth" | "google_ucp" | "ucp" | null;
  ucpProfileUrl?: string | null;
  signerJwk: Record<string, unknown> | null;
  oauth: AgentBouncerOAuthResult;
  headers: Headers;
  url: string;
  method: string;
  agentKitVerifier?: AgentKitVerifier;
  passportVerifiers?: CustomPassportVerifier[];
}): Promise<AgentPassportEvidence[]> {
  const {
    bundle,
    provider,
    signatureAgent,
    signatureProtocol,
    ucpProfileUrl,
    signerJwk,
    oauth,
    headers,
    url,
    method,
    agentKitVerifier,
    passportVerifiers,
  } = params;

  const now = Date.now();
  const passports: AgentPassportEvidence[] = [];
  const expectedHost = new URL(url).host.toLowerCase();

  let signerJwkThumbprint: string | null = null;
  if (signerJwk) {
    try {
      signerJwkThumbprint = await calculateJwkThumbprint(signerJwk as JWK, "sha256");
    } catch {
      signerJwkThumbprint = null;
    }
  }

  if (provider?.passports?.length) {
    for (const item of provider.passports) {
      if (item.status !== "ACTIVE") continue;
      if (item.expiresAt && Date.parse(item.expiresAt) <= now) continue;

      passports.push({
        scheme: item.scheme,
        assertionType: item.assertionType,
        source: "bundle",
        status: "verified",
        issuer: item.issuer,
        subject: item.subject ?? provider.slug,
        humanId: item.humanId ?? null,
        score: item.score,
        claims: item.claims,
      });
    }
  }

  if (signatureProtocol === "google_ucp" || signatureProtocol === "ucp") {
    const hasUcpScheme = passports.some((p) => p.scheme === "ucp" && p.status === "verified");
    if (!hasUcpScheme) {
      passports.push({
        scheme: "ucp",
        assertionType: "UCP_RFC9421_SIGNATURE",
        source: "header",
        status: "verified",
        issuer: signatureAgent ?? "ucp",
        subject: ucpProfileUrl ?? signatureAgent,
        humanId: oauth.authenticated ? oauth.sub : null,
        score: signatureProtocol === "google_ucp" ? 95 : 80,
        claims: { popBound: true },
      });
    }

    if (
      signatureProtocol === "google_ucp" &&
      !passports.some((p) => p.scheme === "google_ucp" && p.status === "verified")
    ) {
      passports.push({
        scheme: "google_ucp",
        assertionType: "GOOGLE_UCP_PLATFORM",
        source: "header",
        status: "verified",
        issuer: signatureAgent ?? "https://ucp.goog",
        subject: ucpProfileUrl ?? signatureAgent,
        humanId: oauth.authenticated ? oauth.sub : null,
        score: 95,
        claims: { popBound: true },
      });
    }
  }

  // World Agent Pass (https://auth.world.org / https://world.org/oidc/acr/*)
  const isWorldIdIssuer =
    oauth.issuer === "https://auth.world.org" || oauth.issuer === "https://sandbox.auth.world.org";
  const isWorldAcr = typeof oauth.acr === "string" && oauth.acr.startsWith("https://world.org/oidc/acr/");
  if (oauth.authenticated && (isWorldIdIssuer || isWorldAcr)) {
    const isOrb = typeof oauth.acr === "string" && oauth.acr.includes("/orb");
    const isSelfie =
      typeof oauth.acr === "string" && (oauth.acr.includes("/selfie") || oauth.acr.includes("face"));
    const worldScore = isOrb ? 95 : isSelfie ? 90 : 85;

    passports.push({
      scheme: "world_agent_pass",
      assertionType: isOrb
        ? "WORLD_ID_ORB_VERIFIED"
        : isSelfie
          ? "WORLD_ID_SELFIE_VERIFIED"
          : "WORLD_ID_AGENT_PASS",
      source: "oauth",
      status: "verified",
      issuer: oauth.issuer ?? "https://auth.world.org",
      subject: oauth.sub,
      humanId: oauth.sub,
      score: worldScore,
      claims: {
        ...(oauth.acr ? { acr: oauth.acr } : {}),
        ...(oauth.authTime ? { authTime: oauth.authTime } : {}),
      },
    });

    if (
      (isOrb || isSelfie) &&
      !passports.some((p) => p.scheme === "human_verified" && p.status === "verified")
    ) {
      passports.push({
        scheme: "human_verified",
        assertionType: isOrb ? "WORLD_ID_ORB" : "WORLD_ID_SELFIE",
        source: "oauth",
        status: "verified",
        issuer: oauth.issuer ?? "https://auth.world.org",
        subject: oauth.sub,
        humanId: oauth.sub,
        score: worldScore,
      });
    }
  }

  if (oauth.authenticated && oauth.actor?.sub) {
    passports.push({
      scheme: "oauth_actor",
      assertionType: "DELEGATED_AGENT_ACTOR",
      source: "oauth",
      status: "verified",
      issuer: oauth.issuer ?? "oauth",
      subject: oauth.actor.sub,
      humanId: oauth.sub,
      score: 80,
      claims: { userSub: oauth.sub, clientId: oauth.actor.clientId ?? oauth.clientId ?? null },
    });
  } else if (oauth.authenticated && oauth.workloadType === "spiffe") {
    passports.push({
      scheme: "spiffe",
      assertionType: "WORKLOAD_SPIFFE_ID",
      source: "oauth",
      status: "verified",
      issuer: oauth.issuer ?? "spiffe",
      subject: oauth.sub,
      humanId: null,
      score: 85,
    });
  } else if (oauth.authenticated && oauth.workloadType === "autonomous_app") {
    passports.push({
      scheme: "enterprise_oidc",
      assertionType: "AUTONOMOUS_AGENT_WORKLOAD",
      source: "oauth",
      status: "verified",
      issuer: oauth.issuer ?? "oidc",
      subject: oauth.clientId ?? oauth.sub,
      humanId: null,
      score: 80,
    });
  }

  const portableHeader = headers.get("agent-passport") ?? headers.get("sec-agent-passport");
  const portablePassport = await inspectPortablePassportJwt({
    rawHeader: portableHeader,
    bundle,
    expectedHost,
    signatureAgent,
    signerJwkThumbprint,
  });
  if (portablePassport) {
    passports.push(portablePassport);
  }

  const agentKitHeader = headers.get("agentkit") ?? headers.get("x-agentkit");
  const agentKitPassport = await inspectWorldAgentKitHeader({
    rawHeader: agentKitHeader,
    url,
    method,
    verifier: agentKitVerifier,
  });
  if (agentKitPassport) {
    passports.push(agentKitPassport);
  }

  const advertisedCardUrl = headers.get("a2a-agent-card") ?? headers.get("x-a2a-agent-card");
  const hasVerifiedA2a = passports.some((p) => p.scheme === "a2a_signed_card" && p.status === "verified");
  if (advertisedCardUrl && !hasVerifiedA2a) {
    try {
      const parsedUrl = new URL(advertisedCardUrl.trim());
      if (parsedUrl.protocol === "https:") {
        passports.push({
          scheme: "a2a_card_hint",
          assertionType: "UNVERIFIED_CARD_HINT",
          source: "header",
          status: "presented",
          issuer: parsedUrl.origin,
          subject: parsedUrl.toString().slice(0, 500),
          humanId: null,
          score: null,
        });
      }
    } catch {
      // Ignore malformed card URL hint
    }
  }

  if (passportVerifiers?.length) {
    const pluginCtx = {
      headers,
      url,
      method,
      signatureAgent,
      signerJwkThumbprint,
      providerSlug: provider?.slug ?? null,
      oauth,
    };

    for (const plugin of passportVerifiers) {
      try {
        const out = await plugin(pluginCtx);
        if (Array.isArray(out)) {
          passports.push(...out);
        } else if (out) {
          passports.push(out);
        }
      } catch {
        // Ignore faulty external plugin
      }
    }
  }

  return passports;
}