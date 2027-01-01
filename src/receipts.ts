// SDK/src/receipts.ts
import { createHash, randomUUID } from "node:crypto";
import { AgentBouncerError } from "./errors.js";
import { canonicalizeJcs, loadPrivateJwkSigner, loadPublicJwkVerifier } from "./jwk-crypto.js";
import type { ThreeLayerIdentityContext } from "./mandates.js";

export type AgentActionAuditReceiptV2 = {
  schemaVersion: 2;
  receiptId: string;
  decisionId: string | null;
  issuedAt: string;
  merchantOrigin: string | null;
  action: {
    protocol: string;
    mcpMethod: string;
    tool: string;
    idempotencyKey: string | null;
    jcsArgumentsSha256: string;
    contentDigest: string | null;
    contentDigestCovered: boolean;
  };
  runner: {
    kind: string;
    runnerId: string | null;
    slug: string | null;
    signatureAgent: string | null;
    keyId: string | null;
    jwkThumbprint: string | null;
    tier: string;
    isMultiTenant: boolean;
  };
  principal: {
    kind: string;
    anchorId: string | null;
    issuer: string | null;
    sybilResistance: string;
  };
  intentMandate: {
    kind: string | null;
    mandateId: string | null;
    popBoundToRunner: boolean;
    constraints: ThreeLayerIdentityContext["intentMandate"]["constraints"];
    constraintCheck: string;
  };
  callerProof: {
    signatureInput: string | null;
    signatureSha256: string | null;
    mandateTokenSha256: string | null;
  };
  policySnapshot: {
    bundleId: string | null;
    bundleSha256: string | null;
  };
};

export type SignedAuditReceiptV2 = {
  receipt: AgentActionAuditReceiptV2;
  receiptJws: string | null;
};

export function computeJcsArgumentsSha256(argumentsPayload: unknown): string {
  const canonical = canonicalizeJcs(argumentsPayload ?? {});
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

function mapJwkToJwsAlg(privateJwk: Record<string, unknown>): string {
  if (privateJwk.kty === "OKP" && privateJwk.crv === "Ed25519") return "EdDSA";
  if (privateJwk.kty === "EC" && privateJwk.crv === "P-256") return "ES256";
  if (privateJwk.kty === "EC" && privateJwk.crv === "P-384") return "ES384";
  if (typeof privateJwk.alg === "string" && privateJwk.alg.trim()) return privateJwk.alg.trim();
  return "PS256";
}

export function signAuditReceiptJws(
  receipt: AgentActionAuditReceiptV2,
  privateJwk: Record<string, unknown>,
): string {
  const kid = typeof privateJwk.kid === "string" && privateJwk.kid.trim() ? privateJwk.kid.trim() : undefined;
  const jwsAlg = mapJwkToJwsAlg(privateJwk);
  const { sign } = loadPrivateJwkSigner(privateJwk);

  const protectedHeader = {
    alg: jwsAlg,
    typ: "agentbouncer-receipt+jws",
    ...(kid ? { kid } : {}),
  };

  const b64Header = Buffer.from(JSON.stringify(protectedHeader), "utf8").toString("base64url");
  const b64Payload = Buffer.from(canonicalizeJcs(receipt), "utf8").toString("base64url");
  const signingInput = new TextEncoder().encode(`${b64Header}.${b64Payload}`);
  const sigBytes = sign(signingInput);
  const b64Sig = Buffer.from(sigBytes).toString("base64url");

  return `${b64Header}.${b64Payload}.${b64Sig}`;
}

export function createAuditReceiptV2(params: {
  decisionId?: string | null;
  issuedAt?: string;
  merchantOrigin?: string | null;
  protocol: string;
  mcpMethod?: string;
  tool: string;
  idempotencyKey?: string | null;
  argumentsPayload: unknown;
  contentDigest?: string | null;
  contentDigestCovered?: boolean;
  identityLayers: ThreeLayerIdentityContext;
  callerSignatureInput?: string | null;
  callerSignatureSha256?: string | null;
  bundleId?: string | null;
  bundleSha256?: string | null;
  signingPrivateJwk?: Record<string, unknown> | null;
}): SignedAuditReceiptV2 {
  const { identityLayers } = params;
  const jcsArgumentsSha256 = computeJcsArgumentsSha256(params.argumentsPayload);

  const receipt: AgentActionAuditReceiptV2 = {
    schemaVersion: 2,
    receiptId: `ab_rcpt_${randomUUID().replace(/-/g, "")}`,
    decisionId: params.decisionId ?? null,
    issuedAt: params.issuedAt ?? new Date().toISOString(),
    merchantOrigin: params.merchantOrigin ?? null,
    action: {
      protocol: params.protocol,
      mcpMethod: params.mcpMethod ?? "tools/call",
      tool: params.tool,
      idempotencyKey: params.idempotencyKey ?? null,
      jcsArgumentsSha256,
      contentDigest: params.contentDigest ?? null,
      contentDigestCovered: params.contentDigestCovered ?? false,
    },
    runner: {
      kind: identityLayers.runner.kind,
      runnerId: identityLayers.runner.runnerId,
      slug: identityLayers.runner.slug,
      signatureAgent: identityLayers.runner.signatureAgent,
      keyId: identityLayers.runner.keyId,
      jwkThumbprint: identityLayers.runner.jwkThumbprint,
      tier: identityLayers.runner.runnerTier,
      isMultiTenant: identityLayers.runner.isMultiTenantPlatform,
    },
    principal: {
      kind: identityLayers.principal.kind,
      anchorId: identityLayers.principal.anchorId,
      issuer: identityLayers.principal.issuer,
      sybilResistance: identityLayers.principal.sybilResistance,
    },
    intentMandate: {
      kind: identityLayers.intentMandate.kind,
      mandateId: identityLayers.intentMandate.mandateId,
      popBoundToRunner: identityLayers.intentMandate.popBoundToRunner,
      constraints: identityLayers.intentMandate.constraints,
      constraintCheck: identityLayers.intentMandate.constraintCheck,
    },
    callerProof: {
      signatureInput: params.callerSignatureInput ?? null,
      signatureSha256: params.callerSignatureSha256 ?? null,
      mandateTokenSha256: identityLayers.intentMandate.mandateTokenSha256,
    },
    policySnapshot: {
      bundleId: params.bundleId ?? null,
      bundleSha256: params.bundleSha256 ?? null,
    },
  };

  const receiptJws = params.signingPrivateJwk ? signAuditReceiptJws(receipt, params.signingPrivateJwk) : null;
  return { receipt, receiptJws };
}

export function verifyAuditReceiptOffline(params: {
  receiptJws: string;
  publicJwk: Record<string, unknown>;
  expectedArguments?: unknown;
}): {
  valid: boolean;
  argumentsMatched: boolean | null;
  kid: string | null;
  receipt: AgentActionAuditReceiptV2 | null;
  reason?: string;
} {
  const parts = params.receiptJws.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, argumentsMatched: null, kid: null, receipt: null, reason: "malformed_jws" };
  }

  const b64Header = parts[0]!;
  const b64Payload = parts[1]!;
  const b64Sig = parts[2]!;

  const b64UrlRe = /^[A-Za-z0-9_-]+$/;
    if (!b64UrlRe.test(b64Header) || !b64UrlRe.test(b64Payload) || !b64UrlRe.test(b64Sig)) {
     return { valid: false, argumentsMatched: null, kid: null, receipt: null, reason: "malformed_jws_encoding" };
    }

  let header: Record<string, unknown>;
  let receipt: AgentActionAuditReceiptV2;

  try {
    header = JSON.parse(Buffer.from(b64Header, "base64url").toString("utf8")) as Record<string, unknown>;
    if (header.typ !== "agentbouncer-receipt+jws" || typeof header.alg !== "string") {
      return { valid: false, argumentsMatched: null, kid: null, receipt: null, reason: "invalid_receipt_header" };
    }
    receipt = JSON.parse(Buffer.from(b64Payload, "base64url").toString("utf8")) as AgentActionAuditReceiptV2;
    if (receipt.schemaVersion !== 2 || !receipt.receiptId || !receipt.action?.jcsArgumentsSha256) {
      return { valid: false, argumentsMatched: null, kid: null, receipt: null, reason: "invalid_receipt_schema" };
    }
  } catch {
    return { valid: false, argumentsMatched: null, kid: null, receipt: null, reason: "invalid_receipt_json" };
  }

  const kid = typeof header.kid === "string" ? header.kid : null;

  try {
    const verifier = loadPublicJwkVerifier(params.publicJwk, header.alg);
    const signingBytes = new TextEncoder().encode(`${b64Header}.${b64Payload}`);
    const sigBytes = new Uint8Array(Buffer.from(b64Sig, "base64url"));

    if (!verifier.verify(signingBytes, sigBytes)) {
      return { valid: false, argumentsMatched: null, kid, receipt: null, reason: "signature_mismatch" };
    }
  } catch (err) {
    if (err instanceof AgentBouncerError) {
      return { valid: false, argumentsMatched: null, kid, receipt: null, reason: err.code };
    }
    return { valid: false, argumentsMatched: null, kid, receipt: null, reason: "verifier_error" };
  }

  let argumentsMatched: boolean | null = null;
  if (params.expectedArguments !== undefined) {
    const expectedHash = computeJcsArgumentsSha256(params.expectedArguments);
    argumentsMatched = expectedHash === receipt.action.jcsArgumentsSha256;
    if (!argumentsMatched) {
      return {
        valid: false,
        argumentsMatched: false,
        kid,
        receipt,
        reason: "arguments_sha256_mismatch",
      };
    }
  }

  return {
    valid: true,
    argumentsMatched,
    kid,
    receipt,
  };
}