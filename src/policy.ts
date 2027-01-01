//SDK/src/policy.ts
import type { Policy } from "./contracts.js";
import { SYBIL_RESISTANCE_RANK, type ThreeLayerIdentityContext } from "./mandates.js";

export type SignatureSummary = {
  status: "absent" | "valid" | "invalid" | "unavailable";
  reason?: string;
  provider?: {
    id: string;
    tier: string;
    status: string;
    trustScore?: number;
    abuseScore?: number;
  } | null;
  projectKey?: {
    id: string;
    scopes: string[];
  } | null;
};

export type OAuthSummary = {
  status: string;
  authenticated: boolean;
  scopes: string[];
};

export type AccessDecision = {
  outcome: "allow" | "deny" | "step_up";
  reason: string;
  matchedRuleId: string | null;
  requiredScopes: string[];
  requirements: Array<"agent_identity" | "resource_access_token">;
};

function matches(configured: string[], actual: string | null) {
  return configured.includes("*") || (actual !== null && configured.includes(actual));
}

function deny(reason: string): AccessDecision {
  return {
    outcome: "deny",
    reason,
    matchedRuleId: null,
    requiredScopes: [],
    requirements: [],
  };
}

export function evaluatePolicy(params: {
  policy: Policy;
  action: string | null;
  tool: string | null;
  snapshotFresh: boolean;
  signature: SignatureSummary;
  oauth: OAuthSummary;
  verifiedPassportSchemes?: string[];
  identity?: ThreeLayerIdentityContext;
}): AccessDecision {
  const {
    policy,
    action,
    tool,
    snapshotFresh,
    signature,
    oauth,
    verifiedPassportSchemes = [],
    identity,
  } = params;

  const NON_SPOOFING_REASONS = new Set(["unknown_keyid", "unsupported_tag"]);
  const allowUnverifiedFallback =
    signature.status === "invalid" &&
    signature.reason !== undefined &&
    NON_SPOOFING_REASONS.has(signature.reason);

  if ((signature.status === "invalid" && !allowUnverifiedFallback) || signature.status === "unavailable") {
    return deny(signature.reason ?? "signature_verification_failed");
  }

  if (oauth.status !== "none" && !oauth.authenticated) {
    return deny(`oauth_token_${oauth.status}`);
  }

  if (signature.provider && ["SUSPENDED", "BANNED", "FRAUD", "REVOKED"].includes(signature.provider.status)) {
    return deny("provider_blocked");
  }

  if (identity?.principal.sanctioned) {
    return deny("principal_blocked");
  }

  if (identity?.intentMandate.present && identity.intentMandate.constraintCheck === "violated") {
    return deny(identity.intentMandate.violationReason ?? "intent_mandate_violated");
  }

  const matching = policy.rules.filter((rule) => matches(rule.actions, action) && matches(rule.tools, tool));
  const explicitDeny = matching.find((rule) => rule.effect === "DENY");

  if (explicitDeny) {
    return {
      ...deny("explicit_policy_deny"),
      matchedRuleId: explicitDeny.id,
    };
  }

  let challenge: AccessDecision | null = null;
  let challengeIsWildcardTool = true;
  let blockedByFreshness = false;
  let blockedByReputation = false;
  let blockedByPassport = false;
  let blockedByPrincipal = false;
  let blockedByMandate = false;

  for (const rule of matching) {
    if (rule.effect !== "ALLOW") {
      continue;
    }

    if (rule.requireFreshSnapshot && !snapshotFresh) {
      blockedByFreshness = true;
      continue;
    }

    if (
      rule.requiredPassports.length > 0 &&
      !rule.requiredPassports.every((scheme) => verifiedPassportSchemes.includes(scheme))
    ) {
      blockedByPassport = true;
      continue;
    }

    if (rule.minPrincipalSybilResistance !== "NONE") {
      const actualSybil = identity?.principal.sybilResistance ?? "NONE";
      if (SYBIL_RESISTANCE_RANK[actualSybil] < SYBIL_RESISTANCE_RANK[rule.minPrincipalSybilResistance]) {
        blockedByPrincipal = true;
        continue;
      }
    }

    if (rule.requireIntentMandate) {
      if (!identity?.intentMandate.verified || identity.intentMandate.constraintCheck !== "satisfied") {
        blockedByMandate = true;
        continue;
      }
    }

    const needsSignature = rule.credential === "signature" || rule.credential === "signature_and_oauth";
    const needsOAuth = rule.credential === "oauth" || rule.credential === "signature_and_oauth";

    if (
      signature.status === "valid" &&
      rule.providerTiers.length > 0 &&
      !rule.providerTiers.some((tier) => tier === signature.provider?.tier)
    ) {
      continue;
    }

    if (rule.minTrustScore > 0 || rule.maxAbuseScore < 100) {
      if (signature.status === "valid") {
        if (!signature.provider) {
          if (rule.minTrustScore > 0) {
            blockedByReputation = true;
            continue;
          }
        } else {
          const trustScore = signature.provider.trustScore ?? 0;
          const abuseScore = Math.max(
            signature.provider.abuseScore ?? 0,
            identity?.principal.principalAbuseScore ?? 0,
          );

          if (trustScore < rule.minTrustScore || abuseScore > rule.maxAbuseScore) {
            blockedByReputation = true;
            continue;
          }
        }
      } else if (!needsSignature) {
        blockedByReputation = true;
        continue;
      }
    }

    if (
      signature.status === "valid" &&
      rule.projectKeyScopes.length > 0 &&
      (!signature.projectKey || !rule.projectKeyScopes.every((scope) => signature.projectKey!.scopes.includes(scope)))
    ) {
      continue;
    }

    if (needsSignature && signature.status === "valid") {
      const signerType = signature.projectKey ? "PROJECT_KEY" : signature.provider ? "PROVIDER" : null;

      if (signerType === null || !rule.signerTypes.includes(signerType)) {
        continue;
      }
    }

    const requirements: AccessDecision["requirements"] = [];

    if (needsSignature && signature.status !== "valid") {
      requirements.push("agent_identity");
    }

    if (needsOAuth && (!oauth.authenticated || !rule.oauthScopes.every((scope) => oauth.scopes.includes(scope)))) {
      requirements.push("resource_access_token");
    }

    if (requirements.length > 0) {
      const candidateIsWildcardTool = rule.tools.includes("*");
      const candidate: AccessDecision = {
        outcome: "step_up",
        reason: requirements.includes("resource_access_token")
          ? oauth.authenticated
            ? "oauth_insufficient_scope"
            : "oauth_token_required"
          : (signature.reason ?? "agent_identity_required"),
        matchedRuleId: rule.id,
        requiredScopes: needsOAuth ? [...rule.oauthScopes] : [],
        requirements,
      };

      const shouldTakeCandidate =
        challenge === null ||
        (challengeIsWildcardTool && !candidateIsWildcardTool) ||
        (challengeIsWildcardTool === candidateIsWildcardTool &&
          !challenge.requirements.includes("resource_access_token") &&
          candidate.requirements.includes("resource_access_token"));

      if (shouldTakeCandidate) {
        challenge = candidate;
        challengeIsWildcardTool = candidateIsWildcardTool;
      }
      continue;
    }

    return {
      outcome: "allow",
      reason: "policy_allowed",
      matchedRuleId: rule.id,
      requiredScopes: [],
      requirements: [],
    };
  }

  if (challenge) {
    return challenge;
  }

  return deny(
    blockedByFreshness
      ? "fresh_snapshot_required"
      : blockedByMandate
        ? "intent_mandate_required"
        : blockedByPrincipal
          ? "principal_anchor_required"
          : blockedByPassport
            ? "passport_required"
            : blockedByReputation
              ? "reputation_threshold_not_met"
              : "no_satisfied_allow_rule",
  );
}