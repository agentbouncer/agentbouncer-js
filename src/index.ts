// SDK/src/index.ts
export { AgentBouncer, createAgentBouncer } from "./client.js";
export { AgentBouncerSigner, createAgentBouncerSigner } from "./signer.js";
export { MemoryReplayStore } from "./replay-store.js";
export type { AgentBouncerReplayStore } from "./replay-store.js";
export { FilePolicySnapshotStore } from "./snapshot-store.js";
export type { PolicySnapshotStore } from "./snapshot-store.js";
export { createContentDigest, verifyContentDigest, verifyRequestContentDigest } from "./digest.js";
export { isOAuthRequired, isOAuthScopeDenied, getRequiredOAuthScopes } from "./oauth.js";
export { AgentBouncerError, AgentBouncerDeniedError } from "./errors.js";
export { MemoryPolicySnapshotStore } from "./memory-snapshot-store.js";
export type { AccessDecision } from "./policy.js";

export type {
  AgentBouncerCheckStatus,
  AgentBouncerClientOptions,
  AgentBouncerMatchedRule,
  AgentBouncerOAuthHint,
  AgentBouncerOAuthResult,
  AgentBouncerOAuthStatus,
  AgentBouncerVerificationChecks,
  AgentBouncerVerificationResult,
  AgentKitVerificationContext,
  AgentKitVerifier,
  AgentPassportEvidence,
  CustomPassportVerifier,
  PassportVerifierPluginContext,
  ReportAgentFeedbackOptions,
  ReportAgentFeedbackResult,
  VerifyRequestOptions,
  AgentBouncerPolicyBundleSnapshot,
} from "./types.js";

export type {
  AgentBouncerSignerOptions,
  SignAgentJsonRequestOptions,
  SignAgentRequestOptions,
} from "./signer.js";

export {
  createMtlsHeaderVerifier,
  createPaymentPassportVerifier,
} from "./verifiers.js";

export type {
  TrustedMtlsOptions,
  PaymentPassportVerifierOptions,
} from "./verifiers.js";

export {
  verifyMcpRequest,
  withMcpProtection,
  buildMcpWwwAuthenticateHeader,
  createMcpDenialResponse,
} from "./mcp.js";

export type {
  ExtractedMcpOperation,
  VerifyMcpRequestOptions,
  McpGuardResult,
} from "./mcp.js";

export { MemoryRateLimitStore, extractClientIp } from "./rate-limit.js";
export type { AgentBouncerRateLimitStore, RateLimitDecision } from "./rate-limit.js";
