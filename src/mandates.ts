// SDK/src/mandates.ts
import { createHash } from "node:crypto";
import { decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { getCompiledBundleIndex } from "./bundle-index.js";
import type { SybilResistanceLevel } from "./contracts.js";
import type { HttpSignatureResult, SignatureSubProtocol } from "./http-signature.js";
import type { AgentBouncerOAuthResult, AgentPassportEvidence } from "./types.js";

const KNOWN_MULTITENANT_AGENT_HOSTS = new Set([
  "chatgpt.com",
  "openai.com",
  "api.openai.com",
  "claude.ai",
  "anthropic.com",
  "ucp.goog",
  "www.google.com",
  "google.com",
  "perplexity.ai",
  "browserbase.com",
  "skyfire.xyz",
]);

const FORBIDDEN_MANDATE_TYPS = new Set([
  "agent-passport+jwt",
  "at+jwt",
  "id_token+jwt",
  "secevent+jwt",
  "agentbouncer-policy-bundle+jws",
  "agentbouncer-threat-delta+jws",
  "agentbouncer-receipt+jws",
]);

const EXPLICIT_MANDATE_TYPS = new Set([
  "agent-intent-mandate+jwt",
  "verifiable-intent+jwt",
  "verifiable-intent+sd-jwt",
  "txn-token+jwt",
  "transaction-token+jwt",
]);

function isKnownMultiTenantUrl(signatureAgent: string | null | undefined): boolean {
  if (!signatureAgent) return false;
  try {
    const host = new URL(signatureAgent).hostname.toLowerCase();
    if (KNOWN_MULTITENANT_AGENT_HOSTS.has(host)) return true;
    for (const d of KNOWN_MULTITENANT_AGENT_HOSTS) {
      if (host.endsWith(`.${d}`)) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function computePrincipalAnchorHash(kind: string, issuer: string, subject: string): string {
  const digest = createHash("sha256")
    .update(`${kind.trim().toLowerCase()}|${issuer.trim().toLowerCase()}|${subject.trim()}`)
    .digest("hex")
    .slice(0, 40);
  return `anc_${digest}`;
}

export const SYBIL_RESISTANCE_RANK: Record<SybilResistanceLevel, number> = {
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
};

export type RunnerIdentityLayer = {
  kind:
    | "provider_directory"
    | "stateless_passport"
    | "project_key"
    | "workload_spiffe"
    | "mtls"
    | "acp_platform"
    | "unverified";
  runnerId: string | null;
  slug: string | null;
  signatureAgent: string | null;
  keyId: string | null;
  jwkThumbprint: string | null;
  protocol: SignatureSubProtocol | "acp" | "mtls" | "oauth" | null;
  isMultiTenantPlatform: boolean;
  runnerTier: "TIER_1" | "TIER_2" | "TIER_3" | "INTERNAL_TEST" | "UNVERIFIED";
  securityPosture: number;
};

export type PrincipalAnchorLayer = {
  kind:
    | "verified_org"
    | "proof_of_human"
    | "oauth_subject"
    | "payment_kyc_account"
    | "domain_control_only"
    | "anonymous";
  anchorId: string | null;
  issuer: string | null;
  subject: string | null;
  domainAgeDays: number | null;
  sybilResistance: SybilResistanceLevel;
  principalTrustScore: number;
  principalAbuseScore: number;
  sanctioned: boolean;
};

export type IntentMandateConstraints = {
  audience: string | null;
  allowedTools: string[] | null;
  maxAmountMinor: string | null;
  currency: string | null;
  cartDigestSha256: string | null;
  jcsArgumentsSha256: string | null;
  expiresAt: string | null;
};

export type IntentMandateLayer = {
  present: boolean;
  verified: boolean;
  kind:
    | "agentbouncer_mandate"
    | "verifiable_intent"
    | "transaction_token"
    | "visa_tap_payer"
    | "x402_authorization"
    | "idempotency_only"
    | null;
  mandateId: string | null;
  mandateTokenSha256: string | null;
  issuer?: string | null;
  principalAnchorId?: string | null;
  approvalMethod?: string | null;
  popBoundToRunner: boolean;
  constraints: IntentMandateConstraints | null;
  constraintCheck: "satisfied" | "violated" | "unchecked" | "not_applicable";
  violationReason: string | null;
};

export type ThreeLayerIdentityContext = {
  runner: RunnerIdentityLayer;
  principal: PrincipalAnchorLayer;
  intentMandate: IntentMandateLayer;
};

export async function inspectIntentMandate(params: {
  bundle: AgentBouncerPolicyBundle;
  headers: Headers;
  url: string;
  tool: string | null;
  runnerJwkThumbprint: string | null;
  signatureTag: string | null;
  signatureNonce: string | null;
  verifiedPassports: AgentPassportEvidence[];
  requestedAmountMinor?: string | number | bigint | null;
  requestedCurrency?: string | null;
  requestedCartDigestSha256?: string | null;
  requestedArgumentsSha256?: string | null;
}): Promise<IntentMandateLayer> {
  const {
    bundle,
    headers,
    url,
    tool,
    runnerJwkThumbprint,
    signatureTag,
    signatureNonce,
    verifiedPassports,
    requestedAmountMinor,
    requestedCurrency,
    requestedCartDigestSha256,
    requestedArgumentsSha256,
  } = params;

  const compiled = getCompiledBundleIndex(bundle);
  const expectedHost = new URL(url).host.toLowerCase();

  const rawMandateHeader =
    headers.get("agent-intent-mandate") ??
    headers.get("verifiable-intent") ??
    headers.get("transaction-token") ??
    headers.get("txn-token");

  if (rawMandateHeader) {
    const token = rawMandateHeader.trim().replace(/^Bearer\s+/i, "");
    const tokenSha256 = createHash("sha256").update(token, "utf8").digest("hex");

    const kindHint: IntentMandateLayer["kind"] = headers.has("verifiable-intent")
      ? "verifiable_intent"
      : headers.has("transaction-token") || headers.has("txn-token")
        ? "transaction_token"
        : "agentbouncer_mandate";

    let issuerName: string;
    let normalizedHeaderTyp: string | null = null;
    try {
      const protectedHeader = decodeProtectedHeader(token);
      normalizedHeaderTyp =
        typeof protectedHeader.typ === "string"
          ? protectedHeader.typ.trim().toLowerCase().replace(/^application\//, "")
          : null;

      if (normalizedHeaderTyp && FORBIDDEN_MANDATE_TYPS.has(normalizedHeaderTyp)) {
        return {
          present: true,
          verified: false,
          kind: kindHint,
          mandateId: null,
          mandateTokenSha256: tokenSha256,
          popBoundToRunner: false,
          constraints: null,
          constraintCheck: "violated",
          violationReason: "token_type_confusion_rejected",
        };
      }

      const decoded = decodeJwt(token);
      if (typeof decoded.iss !== "string" || !decoded.iss) {
        throw new Error("missing_iss");
      }
      issuerName = decoded.iss;
    } catch {
      return {
        present: true,
        verified: false,
        kind: kindHint,
        mandateId: null,
        mandateTokenSha256: tokenSha256,
        popBoundToRunner: false,
        constraints: null,
        constraintCheck: "violated",
        violationReason: "malformed_mandate_jwt",
      };
    }

    const passportIssuer = compiled.getPassportIssuer(issuerName);
    const oauthIssuer = !passportIssuer ? compiled.getOAuthIssuer(issuerName) : null;
    const resolver = passportIssuer?.jwksResolver ?? oauthIssuer?.jwksResolver ?? null;
    const algorithms =
      passportIssuer?.issuerConfig.algorithms ?? oauthIssuer?.issuerConfig.algorithms ?? ["EdDSA", "ES256"];
    const keysValidUntil =
      passportIssuer?.issuerConfig.keysValidUntil ?? oauthIssuer?.issuerConfig.keysValidUntil ?? null;

    if (!resolver || !keysValidUntil || Date.parse(keysValidUntil) <= Date.now()) {
      return {
        present: true,
        verified: false,
        kind: kindHint,
        mandateId: null,
        mandateTokenSha256: tokenSha256,
        popBoundToRunner: false,
        constraints: null,
        constraintCheck: "violated",
        violationReason: "untrusted_or_expired_mandate_issuer",
      };
    }

    try {
      const { payload } = await jwtVerify(token, resolver, {
        issuer: issuerName,
        algorithms,
        requiredClaims: ["iss", "exp"],
        clockTolerance: 30,
      });

      const hasExplicitMandateStructure =
        (normalizedHeaderTyp !== null && EXPLICIT_MANDATE_TYPS.has(normalizedHeaderTyp)) ||
        isRecord(payload.constraints) ||
        isRecord(payload.txn_ctx) ||
        typeof payload.mandate_type === "string";

      if (!hasExplicitMandateStructure || typeof payload.passport_scheme === "string") {
        return {
          present: true,
          verified: false,
          kind: kindHint,
          mandateId: null,
          mandateTokenSha256: tokenSha256,
          popBoundToRunner: false,
          constraints: null,
          constraintCheck: "violated",
          violationReason: "token_not_an_intent_mandate",
        };
      }

      const mandateId =
        typeof payload.jti === "string" && payload.jti.trim()
          ? payload.jti.trim().slice(0, 200)
          : tokenSha256.slice(0, 32);

      if (compiled.isMandateRevoked(mandateId)) {
        return {
          present: true,
          verified: false,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          popBoundToRunner: false,
          constraints: null,
          constraintCheck: "violated",
          violationReason: "mandate_revoked",
        };
      }

      const cnf = isRecord(payload.cnf) ? payload.cnf : null;
      const expectedJkt = typeof cnf?.jkt === "string" ? cnf.jkt : null;
      const popBound = Boolean(expectedJkt && runnerJwkThumbprint && expectedJkt === runnerJwkThumbprint);

      if (expectedJkt && !popBound) {
        return {
          present: true,
          verified: false,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          popBoundToRunner: false,
          constraints: null,
          constraintCheck: "violated",
          violationReason: "mandate_cnf_jkt_mismatch",
        };
      }

      const audList = Array.isArray(payload.aud)
        ? payload.aud.filter((a): a is string => typeof a === "string")
        : typeof payload.aud === "string"
          ? [payload.aud]
          : [];

      const matchedAudience = audList.find((aud) => {
        if (aud === "*") return false;
        const cleanAud = aud.toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
        return cleanAud === expectedHost;
      });

      if (audList.length === 0 || !matchedAudience) {
        return {
          present: true,
          verified: false,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          popBoundToRunner: popBound,
          constraints: null,
          constraintCheck: "violated",
          violationReason: "mandate_audience_mismatch",
        };
      }

      const rawConstraints = isRecord(payload.constraints) ? payload.constraints : payload;

      const allowedTools = Array.isArray(rawConstraints.allowed_tools)
        ? rawConstraints.allowed_tools.filter((t): t is string => typeof t === "string")
        : Array.isArray(rawConstraints.allowedTools)
          ? rawConstraints.allowedTools.filter((t): t is string => typeof t === "string")
          : null;

      const maxAmountMinor =
        typeof rawConstraints.max_amount_minor === "string" || typeof rawConstraints.max_amount_minor === "number"
          ? String(rawConstraints.max_amount_minor)
          : typeof rawConstraints.maxAmountMinor === "string" || typeof rawConstraints.maxAmountMinor === "number"
            ? String(rawConstraints.maxAmountMinor)
            : null;

      const currency =
        typeof rawConstraints.currency === "string" ? rawConstraints.currency.toUpperCase().slice(0, 12) : null;
      const cartDigestSha256 =
        typeof rawConstraints.cart_sha256 === "string"
          ? rawConstraints.cart_sha256
          : typeof rawConstraints.cartDigestSha256 === "string"
            ? rawConstraints.cartDigestSha256
            : null;
      const jcsArgumentsSha256 =
        typeof rawConstraints.jcs_args_sha256 === "string"
          ? rawConstraints.jcs_args_sha256
          : typeof rawConstraints.jcsArgumentsSha256 === "string"
            ? rawConstraints.jcsArgumentsSha256
            : null;
      const expiresAt = typeof payload.exp === "number" ? new Date(payload.exp * 1000).toISOString() : null;

      const principalAnchorId =
        typeof payload.anchor_id === "string" && payload.anchor_id.trim()
          ? payload.anchor_id.trim().slice(0, 160)
          : null;
      const approvalMethod =
        typeof payload.approval_method === "string" ? payload.approval_method.slice(0, 64) : null;

      const constraints: IntentMandateConstraints = {
        audience: matchedAudience,
        allowedTools,
        maxAmountMinor,
        currency,
        cartDigestSha256,
        jcsArgumentsSha256,
        expiresAt,
      };

      if (
        allowedTools &&
        allowedTools.length > 0 &&
        tool &&
        !allowedTools.includes("*") &&
        !allowedTools.includes(tool)
      ) {
        return {
          present: true,
          verified: true,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          issuer: issuerName,
          principalAnchorId,
          approvalMethod,
          popBoundToRunner: popBound,
          constraints,
          constraintCheck: "violated",
          violationReason: `tool_not_in_mandate:${tool}`,
        };
      }

      if (
        jcsArgumentsSha256 &&
        requestedArgumentsSha256 &&
        jcsArgumentsSha256.toLowerCase() !== requestedArgumentsSha256.toLowerCase()
      ) {
        return {
          present: true,
          verified: true,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          issuer: issuerName,
          principalAnchorId,
          approvalMethod,
          popBoundToRunner: popBound,
          constraints,
          constraintCheck: "violated",
          violationReason: "arguments_digest_mismatch",
        };
      }

      if (maxAmountMinor !== null && requestedAmountMinor != null) {
        try {
          if (BigInt(requestedAmountMinor) > BigInt(maxAmountMinor)) {
            return {
              present: true,
              verified: true,
              kind: kindHint,
              mandateId,
              mandateTokenSha256: tokenSha256,
              issuer: issuerName,
              principalAnchorId,
              approvalMethod,
              popBoundToRunner: popBound,
              constraints,
              constraintCheck: "violated",
              violationReason: "amount_exceeds_mandate_max",
            };
          }
        } catch {
          return {
            present: true,
            verified: true,
            kind: kindHint,
            mandateId,
            mandateTokenSha256: tokenSha256,
            issuer: issuerName,
            principalAnchorId,
            approvalMethod,
            popBoundToRunner: popBound,
            constraints,
            constraintCheck: "violated",
            violationReason: "invalid_amount_format",
          };
        }
      }

      if (currency && requestedCurrency && currency !== requestedCurrency.toUpperCase()) {
        return {
          present: true,
          verified: true,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          issuer: issuerName,
          principalAnchorId,
          approvalMethod,
          popBoundToRunner: popBound,
          constraints,
          constraintCheck: "violated",
          violationReason: "currency_mismatch",
        };
      }

      if (cartDigestSha256 && requestedCartDigestSha256 && cartDigestSha256 !== requestedCartDigestSha256) {
        return {
          present: true,
          verified: true,
          kind: kindHint,
          mandateId,
          mandateTokenSha256: tokenSha256,
          issuer: issuerName,
          principalAnchorId,
          approvalMethod,
          popBoundToRunner: popBound,
          constraints,
          constraintCheck: "violated",
          violationReason: "cart_digest_mismatch",
        };
      }

      return {
        present: true,
        verified: true,
        kind: kindHint,
        mandateId,
        mandateTokenSha256: tokenSha256,
        issuer: issuerName,
        principalAnchorId,
        approvalMethod,
        popBoundToRunner: popBound,
        constraints,
        constraintCheck: "satisfied",
        violationReason: null,
      };
    } catch {
      return {
        present: true,
        verified: false,
        kind: kindHint,
        mandateId: null,
        mandateTokenSha256: tokenSha256,
        popBoundToRunner: false,
        constraints: null,
        constraintCheck: "violated",
        violationReason: "mandate_signature_or_exp_invalid",
      };
    }
  }

  if (signatureTag === "agent-payer-auth") {
    return {
      present: true,
      verified: true,
      kind: "visa_tap_payer",
      mandateId: signatureNonce ?? null,
      mandateTokenSha256: null,
      popBoundToRunner: true,
      constraints: null,
      constraintCheck: "satisfied",
      violationReason: null,
    };
  }

  const x402Passport = verifiedPassports.find((p) => p.scheme === "x402" && p.status === "verified");
  if (x402Passport) {
    return {
      present: true,
      verified: true,
      kind: "x402_authorization",
      mandateId: x402Passport.subject,
      mandateTokenSha256: null,
      popBoundToRunner: false,
      constraints: null,
      constraintCheck: "satisfied",
      violationReason: null,
    };
  }

  const idemKey = headers.get("idempotency-key")?.trim() || null;
  if (idemKey) {
    return {
      present: false,
      verified: false,
      kind: "idempotency_only",
      mandateId: idemKey.slice(0, 255),
      mandateTokenSha256: null,
      popBoundToRunner: false,
      constraints: null,
      constraintCheck: "not_applicable",
      violationReason: null,
    };
  }

  return {
    present: false,
    verified: false,
    kind: null,
    mandateId: null,
    mandateTokenSha256: null,
    popBoundToRunner: false,
    constraints: null,
    constraintCheck: "not_applicable",
    violationReason: null,
  };
}

export async function resolveThreeLayerIdentity(params: {
  bundle: AgentBouncerPolicyBundle;
  signature: HttpSignatureResult | { status: "unavailable"; reason: string };
  oauth: AgentBouncerOAuthResult;
  verifiedPassports: AgentPassportEvidence[];
  headers: Headers;
  url: string;
  tool: string | null;
  requestedAmountMinor?: string | number | bigint | null;
  requestedCurrency?: string | null;
  requestedCartDigestSha256?: string | null;
  requestedArgumentsSha256?: string | null;
}): Promise<ThreeLayerIdentityContext> {
  const { bundle, signature, oauth, verifiedPassports, headers, url, tool } = params;
  const compiled = getCompiledBundleIndex(bundle);

  const validSig = signature.status === "valid" ? signature : null;
  const provider = validSig?.provider ?? null;
  const projectKey = validSig?.projectKey ?? null;

  const isMultiTenant = Boolean(provider?.isMultiTenant) || isKnownMultiTenantUrl(validSig?.signatureAgent);

  let runner: RunnerIdentityLayer;
  if (validSig && projectKey) {
    runner = {
      kind: "project_key",
      runnerId: projectKey.id,
      slug: projectKey.name,
      signatureAgent: validSig.signatureAgent,
      keyId: validSig.keyid,
      jwkThumbprint: validSig.jwkThumbprint,
      protocol: validSig.subProtocol,
      isMultiTenantPlatform: false,
      runnerTier: "INTERNAL_TEST",
      securityPosture: 75,
    };
  } else if (validSig && provider) {
    runner = {
      kind: validSig.resolvedViaStatelessPassport ? "stateless_passport" : "provider_directory",
      runnerId: provider.id,
      slug: provider.slug,
      signatureAgent: validSig.signatureAgent,
      keyId: validSig.keyid,
      jwkThumbprint: validSig.jwkThumbprint,
      protocol: validSig.subProtocol,
      isMultiTenantPlatform: isMultiTenant,
      runnerTier:
        provider.tier === "TIER_1" || provider.tier === "TIER_2" || provider.tier === "TIER_3"
          ? provider.tier
          : "TIER_3",
      securityPosture: provider.securityPosture,
    };
  } else {
    const spiffe = verifiedPassports.find((p) => p.scheme === "spiffe");
    const mtls = verifiedPassports.find((p) => p.scheme === "mtls_client_cert");
    const acp = verifiedPassports.find((p) => p.scheme === "acp" && p.assertionType === "ACP_MERCHANT_TOKEN");

    if (spiffe || mtls) {
      const p = (spiffe ?? mtls)!;
      runner = {
        kind: spiffe ? "workload_spiffe" : "mtls",
        runnerId: p.subject,
        slug: p.scheme,
        signatureAgent: null,
        keyId: null,
        jwkThumbprint: null,
        protocol: "mtls",
        isMultiTenantPlatform: false,
        runnerTier: "TIER_2",
        securityPosture: 90,
      };
    } else if (acp) {
      runner = {
        kind: "acp_platform",
        runnerId: "acp:merchant_token",
        slug: "acp-platform",
        signatureAgent: null,
        keyId: null,
        jwkThumbprint: null,
        protocol: "acp",
        isMultiTenantPlatform: true,
        runnerTier: "TIER_1",
        securityPosture: 92,
      };
    } else {
      runner = {
        kind: "unverified",
        runnerId: null,
        slug: null,
        signatureAgent: null,
        keyId: null,
        jwkThumbprint: null,
        protocol: oauth.authenticated ? "oauth" : null,
        isMultiTenantPlatform: false,
        runnerTier: "UNVERIFIED",
        securityPosture: 0,
      };
    }
  }

  let principal: PrincipalAnchorLayer = {
    kind: "anonymous",
    anchorId: null,
    issuer: null,
    subject: null,
    domainAgeDays: provider?.domainAgeDays ?? null,
    sybilResistance: "NONE",
    principalTrustScore: 0,
    principalAbuseScore: 0,
    sanctioned: false,
  };

  const humanPassport = verifiedPassports.find(
    (p) =>
      p.scheme === "human_verified" ||
      p.scheme === "world_agent_pass" ||
      (p.scheme === "world_agentkit" && Boolean(p.humanId)),
  );
  const orgPassport = verifiedPassports.find((p) => p.scheme === "org_verified" || p.scheme === "enterprise_oidc");
  const paymentPassport = verifiedPassports.find((p) => p.scheme === "skyfire_kya" || p.scheme === "x402");
  const portableWithHuman = verifiedPassports.find(
    (p) => p.scheme === "agentbouncer_passport" && (Boolean(p.humanId) || Boolean(p.claims?.anchorId)),
  );

  if (humanPassport) {
    const subj = humanPassport.humanId ?? humanPassport.subject ?? "human";
    principal = {
      kind: "proof_of_human",
      anchorId: computePrincipalAnchorHash("human", humanPassport.issuer, subj),
      issuer: humanPassport.issuer,
      subject: subj,
      domainAgeDays: null,
      sybilResistance: "HIGH",
      principalTrustScore: humanPassport.score ?? 90,
      principalAbuseScore: 0,
      sanctioned: false,
    };
  } else if (orgPassport) {
    const subj = orgPassport.subject ?? provider?.slug ?? "org";
    principal = {
      kind: "verified_org",
      anchorId: computePrincipalAnchorHash("org", orgPassport.issuer, subj),
      issuer: orgPassport.issuer,
      subject: subj,
      domainAgeDays: provider?.domainAgeDays ?? null,
      sybilResistance: "HIGH",
      principalTrustScore: orgPassport.score ?? 85,
      principalAbuseScore: provider?.abuseScore ?? 0,
      sanctioned: false,
    };
  } else if (portableWithHuman) {
    const precomputedAnchor =
      typeof portableWithHuman.claims?.anchorId === "string" ? portableWithHuman.claims.anchorId : null;
    const subj = portableWithHuman.humanId ?? portableWithHuman.subject ?? "portable";
    principal = {
      kind: portableWithHuman.humanId ? "oauth_subject" : "verified_org",
      anchorId: precomputedAnchor ?? computePrincipalAnchorHash("passport", portableWithHuman.issuer, subj),
      issuer: portableWithHuman.issuer,
      subject: subj,
      domainAgeDays: provider?.domainAgeDays ?? null,
      sybilResistance: "MEDIUM",
      principalTrustScore: portableWithHuman.score ?? 80,
      principalAbuseScore: provider?.abuseScore ?? 0,
      sanctioned: false,
    };
  } else if (oauth.authenticated && oauth.sub && oauth.issuer) {
    principal = {
      kind: "oauth_subject",
      anchorId: computePrincipalAnchorHash("oauth", oauth.issuer, oauth.sub),
      issuer: oauth.issuer,
      subject: oauth.sub,
      domainAgeDays: null,
      sybilResistance: "MEDIUM",
      principalTrustScore: 80,
      principalAbuseScore: 0,
      sanctioned: false,
    };
  } else if (paymentPassport && paymentPassport.subject) {
    principal = {
      kind: "payment_kyc_account",
      anchorId: computePrincipalAnchorHash("payment", paymentPassport.issuer, paymentPassport.subject),
      issuer: paymentPassport.issuer,
      subject: paymentPassport.subject,
      domainAgeDays: null,
      sybilResistance: paymentPassport.scheme === "skyfire_kya" ? "MEDIUM" : "LOW",
      principalTrustScore: paymentPassport.score ?? 75,
      principalAbuseScore: 0,
      sanctioned: false,
    };
  } else if (provider && !isMultiTenant) {
    const isStrongTier = provider.tier === "TIER_1" || provider.tier === "TIER_2";
    principal = {
      kind: isStrongTier ? "verified_org" : "domain_control_only",
      anchorId: computePrincipalAnchorHash("provider_owner", "agentbouncer", provider.id),
      issuer: "agentbouncer.io",
      subject: provider.slug,
      domainAgeDays: provider.domainAgeDays ?? null,
      sybilResistance: provider.sybilResistance ?? (isStrongTier ? "MEDIUM" : "LOW"),
      principalTrustScore: provider.trustScore,
      principalAbuseScore: provider.abuseScore,
      sanctioned: false,
    };
  }

  const intentMandate = await inspectIntentMandate({
    bundle,
    headers,
    url,
    tool,
    runnerJwkThumbprint: runner.jwkThumbprint,
    signatureTag: validSig?.tag ?? null,
    signatureNonce: validSig?.nonce ?? null,
    verifiedPassports,
    requestedAmountMinor: params.requestedAmountMinor,
    requestedCurrency: params.requestedCurrency,
    requestedCartDigestSha256: params.requestedCartDigestSha256,
    requestedArgumentsSha256: params.requestedArgumentsSha256,
  });

  if (principal.kind === "anonymous" && intentMandate.verified && intentMandate.principalAnchorId) {
    const isPasskey = intentMandate.approvalMethod === "passkey_webauthn";
    principal = {
      kind: isPasskey ? "proof_of_human" : "oauth_subject",
      anchorId: intentMandate.principalAnchorId,
      issuer: intentMandate.issuer ?? "agentbouncer.io",
      subject: intentMandate.principalAnchorId,
      domainAgeDays: null,
      sybilResistance: isPasskey ? "HIGH" : "MEDIUM",
      principalTrustScore: isPasskey ? 92 : 80,
      principalAbuseScore: 0,
      sanctioned: false,
    };
  }

  const principalSanction = compiled.getPrincipalSanction(principal.anchorId);
  if (principalSanction) {
    principal.sanctioned = true;
    principal.principalAbuseScore = Math.max(principal.principalAbuseScore, principalSanction.abuseScore);
    if (principalSanction.action === "BLOCK") {
      principal.principalTrustScore = 0;
    }
  }

  return { runner, principal, intentMandate };
}