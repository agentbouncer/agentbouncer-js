//SDK/src/oauth.ts
import type { AgentBouncerVerificationResult } from "./types.js";

export function isOAuthRequired(verification: AgentBouncerVerificationResult) {
  return (
    !verification.allowed &&
    (verification.hint?.type === "oauth_required" ||
      verification.decision?.requirements.includes("resource_access_token") === true ||
      verification.reason === "oauth_token_required")
  );
}

export function isOAuthScopeDenied(verification: AgentBouncerVerificationResult) {
  return !verification.allowed && verification.reason === "oauth_insufficient_scope";
}

export function getRequiredOAuthScopes(verification: AgentBouncerVerificationResult): string[] {
  return [...(verification.decision?.requiredScopes ?? verification.hint?.requiredScopes ?? [])];
}