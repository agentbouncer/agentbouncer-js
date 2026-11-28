// SDK/src/verifiers.ts
import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import type { AgentPassportEvidence, CustomPassportVerifier } from "./types.js";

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