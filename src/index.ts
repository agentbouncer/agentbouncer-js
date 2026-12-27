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
export {
  computeJwkThumbprintSync,
  generateEd25519JwkPair,
  generateEs256JwkPair,
} from "./jwk-crypto.js";
export type { Ed25519JwkPair, Es256JwkPair } from "./jwk-crypto.js";
export type { AccessDecision } from "./policy.js";

export type {
  AcpVerificationOptions,
  AgentBouncerCheckStatus,
  AgentBouncerClientOptions,
  AgentBouncerMatchedRule,
  AgentBouncerOAuthHint,
  AgentBouncerOAuthResult,
  AgentBouncerOAuthStatus,
  AgentBouncerPolicyBundleSnapshot,
  AgentBouncerVerificationChecks,
  AgentBouncerVerificationResult,
  AgentKitVerificationContext,
  AgentKitVerifier,
  AgentPassportEvidence,
  CustomPassportVerifier,
  PassportVerifierPluginContext,
  ReportAgentFeedbackOptions,
  ReportAgentFeedbackResult,
  UcpVerificationOptions,
  VerifyRequestOptions,
} from "./types.js";

export type {
  AgentBouncerSignerOptions,
  SignAgentJsonRequestOptions,
  SignAgentRequestOptions,
} from "./signer.js";

export {
  createAcpPassportVerifier,
  createMtlsHeaderVerifier,
  createPaymentPassportVerifier,
  createWorldAgentKitVerifier,
} from "./verifiers.js";

export type {
  PaymentPassportVerifierOptions,
  TrustedMtlsOptions,
  WorldAgentKitAdapterOptions,
  WorldAgentKitSdkLike,
} from "./verifiers.js";

export {
  buildMcpWwwAuthenticateHeader,
  createMcpDenialResponse,
  verifyMcpRequest,
  withMcpProtection,
} from "./mcp.js";

export type {
  ExtractedMcpOperation,
  McpGuardResult,
  VerifyMcpRequestOptions,
} from "./mcp.js";

export {
  MemoryIdempotencyStore,
  buildAcpDiscoveryDocument,
  buildCommerceAuditReceipt,
  buildUcpDiscoveryProfile,
  createAcpWellKnownHandler,
  createCommerceMcpRouter,
  createUcpWellKnownHandler,
  ensureUcpStructuredContent,
  formatUcpMcpToolResult,
  signAcpOrderWebhook,
  signUcpOrderWebhook,
  verifyAcpWebhookSignature,
  withCommerceMcpProtection,
} from "./commerce.js";

export type {
  AcpDiscoveryOptions,
  CommerceAuditReceipt,
  CommerceStoreHandlers,
  CommerceToolContext,
  IdempotencyStore,
  McpToolDescriptor,
  SignAcpOrderWebhookOptions,
  SignUcpOrderWebhookOptions,
  StoredIdempotentResponse,
  UcpDiscoveryOptions,
  WithCommerceMcpProtectionOptions,
} from "./commerce.js";

export { MemoryRateLimitStore, extractClientIp } from "./rate-limit.js";
export type { AgentBouncerRateLimitStore, RateLimitDecision } from "./rate-limit.js";