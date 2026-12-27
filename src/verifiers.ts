// SDK/src/verifiers.ts
import { createHash, timingSafeEqual } from "node:crypto";
import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import type { AcpVerificationOptions, AgentPassportEvidence, CustomPassportVerifier } from "./types.js";

const SAFE_JWT_ALGORITHMS = [
  "EdDSA",
  "ES256",
  "ES384",
  "ES512",
  "RS256",
  "RS384",
  "RS512",
  "PS256",
];

const DEFAULT_ACP_VERSIONS = ["2026-04-17", "2026-01-30"];

export type TrustedMtlsOptions = {
  trustedProxyConfirmed: true;
  verifiedHeader?: string;
  subjectHeader?: string;
  scheme?: string;
};

export function createMtlsHeaderVerifier(options: TrustedMtlsOptions): CustomPassportVerifier {
  const verifiedHeader = options.verifiedHeader ?? "x-client-cert-verified";
  const subjectHeader = options.subjectHeader ?? "x-forwarded-client-cert";
  const scheme = options.scheme ?? "mtls_client_cert";

  return async ({ headers }) => {
    const rawVerified = headers.get(verifiedHeader)?.trim().toLowerCase();
    const xfcc = headers.get(subjectHeader)?.trim();

    if (!rawVerified && !xfcc) {
      return null;
    }

    if (rawVerified && !["1", "true", "success", "verified"].includes(rawVerified)) {
      return {
        scheme,
        assertionType: "MTLS_CLIENT_CERT",
        source: "header",
        status: "invalid",
        issuer: "mtls-proxy",
        subject: null,
        score: 0,
        claims: { reason: "client_cert_not_verified", status: rawVerified },
      };
    }

    const uriMatch = xfcc?.match(/(?:^|[;,])\s*URI="?([^";,]+)"?/i);
    const subjectMatch = xfcc?.match(/(?:^|[;,])\s*Subject="?([^";,]+)"?/i);
    const subject = (uriMatch?.[1] ?? subjectMatch?.[1] ?? xfcc ?? "mtls-verified-client").trim().slice(0, 300);
    const isSpiffe = subject.startsWith("spiffe://");

    return {
      scheme: isSpiffe ? "spiffe" : scheme,
      assertionType: isSpiffe ? "WORKLOAD_SPIFFE_MTLS" : "MTLS_CLIENT_CERT",
      source: "header",
      status: rawVerified ? "verified" : "presented",
      issuer: "mtls-proxy",
      subject,
      score: rawVerified ? 90 : null,
    };
  };
}

export type PaymentPassportVerifierOptions = {
  skyfireIssuer?: {
    issuer: string;
    audience?: string;
    algorithms?: string[];
    jwks: JSONWebKeySet;
  };
  x402Verifier?: (
    rawPaymentHeader: string,
    ctx: { url: string; method: string },
  ) => Promise<{ verified: boolean; payer?: string | null; network?: string | null; reason?: string }>;
};

export function createPaymentPassportVerifier(options: PaymentPassportVerifierOptions = {}): CustomPassportVerifier {
  const skyfireJwks = options.skyfireIssuer ? createLocalJWKSet(options.skyfireIssuer.jwks) : null;

  return async ({ headers, url, method }) => {
    const evidences: AgentPassportEvidence[] = [];

    const skyfireToken = headers.get("skyfire-pay-id")?.trim();
    if (skyfireToken && skyfireToken.length <= 16_384) {
      if (skyfireJwks && options.skyfireIssuer) {
        try {
          const { payload } = await jwtVerify(skyfireToken, skyfireJwks, {
            issuer: options.skyfireIssuer.issuer,
            ...(options.skyfireIssuer.audience ? { audience: options.skyfireIssuer.audience } : {}),
            algorithms: options.skyfireIssuer.algorithms ?? SAFE_JWT_ALGORITHMS,
            requiredClaims: ["iss", "sub", "exp"],
            clockTolerance: 30,
          });
          evidences.push({
            scheme: "skyfire_kya",
            assertionType: "PAYMENT_KYA_TOKEN",
            source: "header",
            status: "verified",
            issuer: options.skyfireIssuer.issuer,
            subject: typeof payload.sub === "string" ? payload.sub.slice(0, 300) : null,
            humanId: typeof payload.hid === "string" ? payload.hid.slice(0, 300) : null,
            score: 90,
          });
        } catch {
          evidences.push({
            scheme: "skyfire_kya",
            assertionType: "PAYMENT_KYA_TOKEN",
            source: "header",
            status: "invalid",
            issuer: options.skyfireIssuer.issuer,
            subject: null,
            score: 0,
            claims: { reason: "skyfire_jwt_invalid" },
          });
        }
      } else {
        try {
          const decoded = decodeJwt(skyfireToken);
          evidences.push({
            scheme: "skyfire_kya",
            assertionType: "PAYMENT_KYA_TOKEN",
            source: "header",
            status: "presented",
            issuer: typeof decoded.iss === "string" ? decoded.iss.slice(0, 200) : "skyfire",
            subject: typeof decoded.sub === "string" ? decoded.sub.slice(0, 300) : null,
            score: null,
          });
        } catch {
          evidences.push({
            scheme: "skyfire_kya",
            assertionType: "PAYMENT_KYA_TOKEN",
            source: "header",
            status: "invalid",
            issuer: "skyfire",
            subject: null,
            score: 0,
            claims: { reason: "malformed_skyfire_token" },
          });
        }
      }
    }

    const x402Header = (headers.get("payment-signature") ?? headers.get("x-payment"))?.trim();
    if (x402Header && x402Header.length <= 16_384) {
      if (options.x402Verifier) {
        const checked = await options.x402Verifier(x402Header, { url, method });
        evidences.push({
          scheme: "x402",
          assertionType: "X402_PAYMENT_PROOF",
          source: "header",
          status: checked.verified ? "verified" : "invalid",
          issuer: checked.network ?? "x402",
          subject: checked.payer ?? null,
          score: checked.verified ? 85 : 0,
          claims: checked.reason ? { reason: checked.reason } : undefined,
        });
      } else {
        evidences.push({
          scheme: "x402",
          assertionType: "X402_PAYMENT_PROOF",
          source: "header",
          status: "presented",
          issuer: "x402",
          subject: null,
          score: null,
        });
      }
    }

    return evidences.length > 0 ? evidences : null;
  };
}

export function createConstantTimeTokenMatcher(tokens: readonly string[]): (candidate: string | null) => boolean {
  const digests = tokens
    .map((t) => t.trim())
    .filter(Boolean)
    .map((t) => createHash("sha256").update(t, "utf8").digest());

  return (candidate: string | null) => {
    if (!candidate || digests.length === 0) return false;
    const candDigest = createHash("sha256").update(candidate.trim(), "utf8").digest();
    let matched = false;
    for (const d of digests) {
      if (timingSafeEqual(candDigest, d)) {
        matched = true;
      }
    }
    return matched;
  };
}

/**
 * Verifies OpenAI / Stripe / Meta Agentic Commerce Protocol (ACP 2026-04-17) requests.
 * Supports both merchant-issued opaque ACP Bearer tokens and OAuth 2.1 JWTs with `API-Version`.
 */
export function createAcpPassportVerifier(options: AcpVerificationOptions = {}): CustomPassportVerifier {
  const allowedVersions = new Set(options.supportedApiVersions ?? DEFAULT_ACP_VERSIONS);
  const matchBearer = createConstantTimeTokenMatcher(options.bearerTokens ?? []);
  const requireVersion = options.requireApiVersionHeader ?? true;

  return async ({ headers, oauth }) => {
    if (options.enabled === false) return null;

    const apiVersion = headers.get("api-version")?.trim() ?? null;
    const rawAuth = headers.get("authorization")?.trim() ?? null;
    const bearerMatch = rawAuth ? /^Bearer[ \t]+([^\s]+)$/i.exec(rawAuth) : null;
    const bearerToken = bearerMatch?.[1] ?? null;
    const isMatchedAcpToken = matchBearer(bearerToken);

    if (!apiVersion && !isMatchedAcpToken) {
      return null;
    }

    if (apiVersion && !allowedVersions.has(apiVersion)) {
      return {
        scheme: "acp",
        assertionType: "ACP_API_REQUEST",
        source: "header",
        status: "invalid",
        issuer: "acp",
        subject: null,
        score: 0,
        claims: { reason: "unsupported_acp_api_version", apiVersion },
      };
    }

    if (requireVersion && !apiVersion) {
      return {
        scheme: "acp",
        assertionType: "ACP_API_REQUEST",
        source: "header",
        status: "invalid",
        issuer: "acp",
        subject: null,
        score: 0,
        claims: { reason: "missing_acp_api_version" },
      };
    }

    const rawTimestamp = headers.get("timestamp")?.trim();
    if (rawTimestamp) {
      const parsedMs = /^\d+$/.test(rawTimestamp) ? Number(rawTimestamp) * 1000 : Date.parse(rawTimestamp);
      if (!Number.isFinite(parsedMs) || Math.abs(Date.now() - parsedMs) > 300_000) {
        return {
          scheme: "acp",
          assertionType: "ACP_API_REQUEST",
          source: "header",
          status: "invalid",
          issuer: "acp",
          subject: null,
          score: 0,
          claims: { reason: "acp_timestamp_expired" },
        };
      }
    }

    if (isMatchedAcpToken) {
      return {
        scheme: "acp",
        assertionType: "ACP_MERCHANT_TOKEN",
        source: "header",
        status: "verified",
        issuer: "acp",
        subject: "acp-platform-client",
        score: 92,
        claims: { apiVersion: apiVersion ?? "2026-04-17", idempotencyKey: headers.get("idempotency-key") },
      };
    }

    if (oauth.authenticated) {
      return {
        scheme: "acp",
        assertionType: "ACP_OAUTH_DELEGATED",
        source: "oauth",
        status: "verified",
        issuer: oauth.issuer ?? "acp",
        subject: oauth.clientId ?? oauth.sub,
        humanId: oauth.sub,
        score: 90,
        claims: { apiVersion: apiVersion ?? "2026-04-17" },
      };
    }

    if (bearerToken && (options.bearerTokens?.length ?? 0) > 0 && bearerToken.split(".").length !== 3) {
      return {
        scheme: "acp",
        assertionType: "ACP_API_REQUEST",
        source: "header",
        status: "invalid",
        issuer: "acp",
        subject: null,
        score: 0,
        claims: { reason: "invalid_acp_bearer_token" },
      };
    }

    return {
      scheme: "acp",
      assertionType: "ACP_API_REQUEST",
      source: "header",
      status: "presented",
      issuer: "acp",
      subject: null,
      score: null,
      claims: { apiVersion },
    };
  };
}
export type WorldAgentKitSdkLike = {
  parseAgentkitHeader: (header: string) => Record<string, unknown>;
  validateAgentkitMessage: (
    payload: any,
    resourceUri: string,
    options?: any,
  ) => Promise<boolean | { valid: boolean; error?: string }> | boolean | { valid: boolean; error?: string };
  verifyAgentkitSignature: (
    payload: any,
    options?: any,
  ) => Promise<boolean | { valid: boolean; error?: string }>;
  createAgentBookVerifier?: (options?: any) => {
    lookupHuman: (address: string, chainId?: string) => Promise<string | null | undefined>;
  };
};

export type WorldAgentKitAdapterOptions = {
  agentBookVerifier?: {
    lookupHuman: (address: string, chainId?: string) => Promise<string | null | undefined>;
  };
  agentBookOptions?: Record<string, unknown>;
  signatureVerifyOptions?: Record<string, unknown>;
  requireHumanRegistration?: boolean;
  replayStore?: {
    consume(digest: string, expiresAt: Date): Promise<boolean>;
  };
  challengeMaxAgeMs?: number;
};

/**
 * Wraps the official `@worldcoin/agentkit` (>= 0.2.1) package into an `AgentKitVerifier`
 * with CAIP-122 validation, EIP-191 / EIP-1271 smart wallet verification, chain-agnostic AgentBook lookup,
 * and optional nonce replay protection.
 */
export function createWorldAgentKitVerifier(
  sdk: WorldAgentKitSdkLike,
  options: WorldAgentKitAdapterOptions = {},
): import("./types.js").AgentKitVerifier {
  const agentBook =
    options.agentBookVerifier ??
    (sdk.createAgentBookVerifier ? sdk.createAgentBookVerifier(options.agentBookOptions) : null);
  const requireHuman = options.requireHumanRegistration ?? true;
  const maxAgeMs = options.challengeMaxAgeMs ?? 300_000;

  return async (headerValue, context) => {
    try {
      const payload = sdk.parseAgentkitHeader(headerValue);
      const address = typeof payload.address === "string" ? payload.address : null;
      const chainId =
        typeof payload.chainId === "string" || typeof payload.chainId === "number"
          ? String(payload.chainId)
          : null;
      const nonce = typeof payload.nonce === "string" ? payload.nonce : null;

      const msgRes = await sdk.validateAgentkitMessage(payload, context.url, { maxAgeMs });
      if (msgRes === false || (typeof msgRes === "object" && msgRes !== null && !msgRes.valid)) {
        return {
          verified: false,
          walletAddress: address,
          chainId,
          reason: typeof msgRes === "object" && msgRes?.error ? msgRes.error : "invalid_agentkit_message",
        };
      }

      const sigRes = await sdk.verifyAgentkitSignature(payload, options.signatureVerifyOptions);
      if (sigRes === false || (typeof sigRes === "object" && sigRes !== null && !sigRes.valid)) {
        return {
          verified: false,
          walletAddress: address,
          chainId,
          reason: typeof sigRes === "object" && sigRes?.error ? sigRes.error : "invalid_agentkit_signature",
        };
      }

      if (options.replayStore && address && nonce) {
        const digest = createHash("sha256")
          .update(`world-agentkit:${address.toLowerCase()}:${nonce}`, "utf8")
          .digest("hex");
        const fresh = await options.replayStore.consume(digest, new Date(Date.now() + maxAgeMs + 30_000));
        if (!fresh) {
          return {
            verified: false,
            walletAddress: address,
            chainId,
            reason: "agentkit_nonce_replayed",
          };
        }
      }

      let humanId: string | null = null;
      if (agentBook && address) {
        const resolved = await agentBook.lookupHuman(address, chainId ?? undefined);
        humanId = typeof resolved === "string" && resolved.trim() ? resolved.trim() : null;
      }

      if (requireHuman && !humanId) {
        return {
          verified: false,
          walletAddress: address,
          chainId,
          reason: "agent_not_registered_in_agentbook",
        };
      }

      return {
        verified: true,
        walletAddress: address,
        chainId,
        humanId,
      };
    } catch {
      return {
        verified: false,
        walletAddress: context.address ?? null,
        chainId: context.chainId ?? null,
        reason: "agentkit_verification_failed",
      };
    }
  };
}