// SDK/src/local-verifier.ts
import { randomUUID } from "node:crypto";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import type { HttpSignatureResult } from "./http-signature.js";
import { verifyHttpSignature } from "./http-signature.js";
import { verifyLocalOAuthToken } from "./local-oauth.js";
import { resolveThreeLayerIdentity } from "./mandates.js";
import { resolveRequestPassports } from "./passports.js";
import { evaluatePolicy } from "./policy.js";
import type { AgentBouncerReplayStore } from "./replay-store.js";
import type {
  AgentBouncerVerificationResult,
  AgentKitVerifier,
  CustomPassportVerifier,
  UcpDynamicProviderResolver,
  VerifyPayloadOptions,
} from "./types.js";

type SignatureResult =
  | HttpSignatureResult
  | {
      status: "unavailable";
      reason: string;
    };

export async function verifyLocally(params: {
  bundle: AgentBouncerPolicyBundle;
  agentKitVerifier?: AgentKitVerifier;
  snapshotFresh: boolean;
  passportVerifiers?: CustomPassportVerifier[];
  ucpResolver?: UcpDynamicProviderResolver;
  payload: VerifyPayloadOptions;
  replayStore: AgentBouncerReplayStore;
  snapshotMeta?: { bundleSha256: string; bundleKeyId: string };
}): Promise<AgentBouncerVerificationResult> {
  const { bundle, payload, snapshotFresh, replayStore, ucpResolver } = params;

  let signature: SignatureResult;

  try {
    signature = await verifyHttpSignature({
      bundle,
      payload,
      replayStore,
      ucpResolver,
    });
  } catch {
    signature = {
      status: "unavailable",
      reason: "signature_verification_unavailable",
    };
  }

  const oauth = await verifyLocalOAuthToken(bundle, payload.userToken ?? null);

  const provider = signature.status === "valid" ? signature.provider : null;
  const projectKey = signature.status === "valid" ? signature.projectKey : null;

  const resolvedSignerJwk =
    signature.status === "valid"
      ? projectKey
        ? (projectKey.publicJwk as Record<string, unknown>)
        : ((provider?.keys.find((key) => key.kid === signature.keyid)?.jwk as Record<string, unknown> | undefined) ??
          null)
      : null;

  const headers = new Headers(payload.headers);
  const passports = await resolveRequestPassports({
    bundle,
    provider,
    signatureAgent: signature.status === "valid" ? signature.signatureAgent : null,
    signatureProtocol: signature.status === "valid" ? signature.protocol : null,
    ucpProfileUrl: signature.status === "valid" ? signature.ucpProfileUrl : null,
    signerJwk: resolvedSignerJwk,
    oauth,
    headers,
    url: payload.url,
    method: payload.method ?? "GET",
    agentKitVerifier: params.agentKitVerifier,
    passportVerifiers: params.passportVerifiers,
  });

  const invalidRuntimePassport = passports.find((item) => item.status === "invalid");
  const verifiedPassports = passports.filter((item) => item.status === "verified");
  const verifiedPassportSchemes = verifiedPassports.map((item) => item.scheme);

  const identityLayers = await resolveThreeLayerIdentity({
    bundle,
    signature,
    oauth,
    verifiedPassports,
    headers,
    url: payload.url,
    tool: payload.tool ?? null,
    requestedAmountMinor: payload.requestedAmountMinor,
    requestedCurrency: payload.requestedCurrency,
    requestedCartDigestSha256: payload.requestedCartDigestSha256,
    requestedArgumentsSha256: payload.requestedArgumentsSha256,
  });

  const TIER_2_RUNTIME_SCHEMES = new Set([
    "org_verified",
    "human_verified",
    "world_agentkit",
    "world_agent_pass",
    "agentbouncer_passport",
    "enterprise_oidc",
    "spiffe",
    "mtls_client_cert",
    "skyfire_kya",
    "google_ucp",
    "acp",
  ]);

  const STANDALONE_IDENTITY_SCHEMES = new Set([
    "agentbouncer_passport",
    "world_agentkit",
    "spiffe",
    "mtls_client_cert",
    "enterprise_oidc",
    "skyfire_kya",
    "acp",
  ]);

  const canUpgradeSignedProvider = (passport: (typeof verifiedPassports)[number]) => {
    if (!TIER_2_RUNTIME_SCHEMES.has(passport.scheme)) {
      return false;
    }

    if (passport.source === "bundle" || passport.source === "oauth") {
      return true;
    }

    if (passport.scheme === "mtls_client_cert" || passport.scheme === "spiffe" || passport.scheme === "acp") {
      return true;
    }

    return passport.claims?.popBound === true;
  };

const combinedAbuseScore = Math.max(
  provider?.abuseScore ?? 0,
  identityLayers.principal.principalAbuseScore,
);
const allowPassportUpgrade = combinedAbuseScore < 50 && !identityLayers.principal.sanctioned;

const hasTier2Passport =
  allowPassportUpgrade &&
  (provider
    ? verifiedPassports.some(canUpgradeSignedProvider)
    : verifiedPassports.some((passport) => TIER_2_RUNTIME_SCHEMES.has(passport.scheme)));

const standalonePassport =
  allowPassportUpgrade
    ? (verifiedPassports.find(
        (passport) =>
          STANDALONE_IDENTITY_SCHEMES.has(passport.scheme) &&
          (passport.scheme !== "agentbouncer_passport" || passport.claims?.popBound === false) &&
          (passport.scheme !== "acp" || passport.assertionType === "ACP_MERCHANT_TOKEN"),
      ) ?? null)
    : null;

const hasVerifiedAcpToken =
  allowPassportUpgrade &&
  verifiedPassports.some((p) => p.scheme === "acp" && p.assertionType === "ACP_MERCHANT_TOKEN");

const maxPassportScore = verifiedPassports.reduce((max, passport) => Math.max(max, passport.score ?? 75), 0);

const effectiveTier = provider
  ? provider.tier === "TIER_3" && hasTier2Passport
    ? ("TIER_2" as const)
    : provider.tier
  : hasVerifiedAcpToken
    ? ("TIER_1" as const)
    : hasTier2Passport
      ? ("TIER_2" as const)
      : ("TIER_3" as const);

const effectiveTrustScore = provider
  ? allowPassportUpgrade
    ? Math.max(provider.trustScore, hasTier2Passport ? Math.max(75, maxPassportScore) : 0)
    : provider.trustScore
  : allowPassportUpgrade
    ? maxPassportScore
    : 0;

const effectiveSignatureStatus =
  signature.status === "absent" && standalonePassport !== null ? ("valid" as const) : signature.status;

const effectiveSignatureProvider = provider
  ? {
      id: provider.id,
      tier: effectiveTier,
      status: provider.status,
      trustScore: effectiveTrustScore,
      abuseScore: combinedAbuseScore,
    }
  : effectiveSignatureStatus === "valid" && !projectKey && standalonePassport
    ? {
        id: `passport:${standalonePassport.scheme}:${standalonePassport.subject ?? "verified"}`,
        tier: effectiveTier,
        status: "VERIFIED",
        trustScore: effectiveTrustScore,
        abuseScore: combinedAbuseScore,
      }
    : null;

  const decision = invalidRuntimePassport
    ? {
        outcome: "deny" as const,
        reason: `invalid_passport_${invalidRuntimePassport.scheme}`,
        matchedRuleId: null,
        requiredScopes: [],
        requirements: [],
      }
    : evaluatePolicy({
        policy: bundle.project.policyConfig,
        action: payload.action ?? null,
        tool: payload.tool ?? null,
        snapshotFresh,
        verifiedPassportSchemes,
        identity: identityLayers,
        signature: {
          status: effectiveSignatureStatus,
          reason: signature.status === "invalid" || signature.status === "unavailable" ? signature.reason : undefined,
          provider: effectiveSignatureProvider,
          projectKey: projectKey ? { id: projectKey.id, scopes: projectKey.scopes } : null,
        },
        oauth,
      });

  const allowed = decision.outcome === "allow";

  const matchedRule = decision.matchedRuleId
    ? bundle.project.policyConfig.rules.find((rule) => rule.id === decision.matchedRuleId)
    : null;

  const detectedProtocol =
    signature.status === "valid"
      ? signature.subProtocol
      : verifiedPassportSchemes.includes("acp")
        ? "acp"
        : oauth.authenticated
          ? "oauth"
          : null;

  const result: AgentBouncerVerificationResult = {
    decisionId: randomUUID(),
    passports,
    identityLayers,
    callerProof: {
      signatureInput: signature.status === "valid" ? signature.rawSignatureInput : null,
      signatureSha256: signature.status === "valid" ? signature.signatureSha256 : null,
      jwkThumbprint: signature.status === "valid" ? signature.jwkThumbprint : null,
      mandateTokenSha256: identityLayers.intentMandate.mandateTokenSha256,
    },
    verified: effectiveSignatureStatus === "valid" || oauth.authenticated,
    allowed,
    reason: allowed ? null : decision.reason,
    detail: signature.status === "invalid" ? signature.detail : null,
    decision,
    verifiedAt: new Date().toISOString(),
    snapshot: {
      bundleId: bundle.bundleId,
      bundleSequence: bundle.bundleSequence,
      fresh: snapshotFresh,
      ...(params.snapshotMeta
        ? {
            bundleSha256: params.snapshotMeta.bundleSha256,
            bundleKeyId: params.snapshotMeta.bundleKeyId,
          }
        : {}),
      offlineUntil: bundle.offlineUntil,
    },
    unverifiedSignature:
      signature.status === "invalid" && (signature.signatureAgent || signature.keyid)
        ? {
            signatureAgent: signature.signatureAgent ?? null,
            keyid: signature.keyid ?? null,
            tag: signature.tag ?? null,
            reason: signature.reason,
          }
        : null,
    checks: {
      ...(signature.status === "invalid" ? signature.checks : {}),
      ...(passports.length > 0
        ? {
            passport: invalidRuntimePassport
              ? "invalid"
              : verifiedPassportSchemes.length > 0
                ? "verified"
                : "presented",
          }
        : {}),
      ...(identityLayers.intentMandate.present
        ? {
            mandate:
              identityLayers.intentMandate.constraintCheck === "satisfied"
                ? "verified"
                : "invalid",
          }
        : {}),
      signature:
        signature.status === "valid"
          ? "valid"
          : signature.status === "absent"
            ? "missing"
            : signature.status === "unavailable"
              ? "unknown"
              : "invalid",
      oauth: oauth.status,
      policy: allowed ? "matched" : "blocked",
    },
    oauth,
    agent:
      signature.status === "valid"
        ? {
            type: projectKey ? "PROJECT_KEY" : "PROVIDER",
            provider: provider?.name ?? null,
            providerSlug: provider?.slug ?? null,
            projectKey: projectKey
              ? {
                  id: projectKey.id,
                  name: projectKey.name,
                  scopes: [...projectKey.scopes],
                }
              : null,
            signatureAgent: signature.signatureAgent,
            keyid: signature.keyid,
          }
        : null,
    provider: provider
      ? {
          id: provider.id,
          slug: provider.slug,
          name: provider.name,
          kind: provider.kind,
          tier: effectiveTier,
          status: provider.status,
          trusted: provider.isTrusted || effectiveTier === "TIER_2",
          isMultiTenant: identityLayers.runner.isMultiTenantPlatform,
          sybilResistance: provider.sybilResistance,
          domainAgeDays: provider.domainAgeDays,
          trustScore: effectiveTrustScore,
          abuseScore: provider.abuseScore,
          identityConfidence: provider.identityConfidence,
          securityPosture: provider.securityPosture,
        }
      : standalonePassport
        ? {
            id: `passport:${standalonePassport.scheme}`,
            slug: `passport-${standalonePassport.scheme}`,
            name: standalonePassport.subject ?? standalonePassport.issuer,
            kind: "EXTERNAL_PASSPORT",
            tier: effectiveTier,
            status: "VERIFIED",
            trusted: effectiveTier === "TIER_1" || effectiveTier === "TIER_2",
            trustScore: effectiveTrustScore,
            abuseScore: 0,
            identityConfidence: effectiveTrustScore,
            securityPosture: 75,
          }
        : null,
    request: {
      method: payload.method ?? "GET",
      path: new URL(payload.url).pathname,
      protocol: detectedProtocol,
      action: payload.action ?? null,
      tool: payload.tool ?? null,
      expectedTag: payload.expectedTag ?? null,
      tag: signature.status === "valid" ? signature.tag : null,
      contentDigest: signature.status === "valid" ? signature.contentDigest : null,
      contentDigestCovered: signature.status === "valid" ? signature.contentDigestCovered : false,
      signatureCreated: signature.status === "valid" ? signature.created : null,
      signatureExpires: signature.status === "valid" ? signature.expires : null,
    },
    policy: {
      mode: bundle.project.policyMode,
      wouldBlockReason: allowed ? null : decision.reason,
      matchedRule: matchedRule
        ? {
            id: matchedRule.id,
            name: matchedRule.name,
            effect: matchedRule.effect,
          }
        : null,
      defaultEffectApplied: matchedRule == null,
    },
    tag: signature.status === "valid" ? signature.tag : null,
    expectedTag: payload.expectedTag ?? null,
  };

  if (decision.outcome === "step_up" && decision.requirements.includes("resource_access_token")) {
    result.hint = {
      type: "oauth_required",
      requiredScopes: [...decision.requiredScopes],
      registeredIssuers: bundle.oauthIssuers.map((issuer) => issuer.issuer),
    };
  }

  return result;
}