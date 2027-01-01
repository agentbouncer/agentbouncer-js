//SDK/src/types.ts
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import type { SignatureSubProtocol } from "./http-signature.js";
import type { ThreeLayerIdentityContext } from "./mandates.js";
import type { AccessDecision } from "./policy.js";
import type { AgentBouncerRateLimitStore } from "./rate-limit.js";
import type { PolicySnapshotStore } from "./snapshot-store.js";

export type AgentBouncerCheckStatus = string;

export type AgentBouncerVerificationChecks = Record<string, AgentBouncerCheckStatus | undefined>;

export type AgentBouncerMatchedRule = {
  id: string;
  name: string;
  effect: "ALLOW" | "DENY";
};

export type AgentBouncerOAuthStatus = "none" | "valid" | "invalid" | "unknown_issuer" | "malformed" | "unavailable";

export type AgentBouncerOAuthResult = {
  status: AgentBouncerOAuthStatus;
  workloadType?: "spiffe" | "autonomous_app" | null;
  authenticated: boolean;
  sub: string | null;
  issuer: string | null;
  scopes: string[];
  error: string | null;
  clientId?: string | null;
  acr?: string | null;
  amr?: string[];
  authTime?: number | null;
  actor?: {
    sub: string;
    clientId?: string | null;
  } | null;
};

export type AgentBouncerOAuthHint = {
  type: "oauth_required";
  requiredScopes: string[];
  registeredIssuers: string[];
};

export type UcpVerificationOptions = {
  enabled?: boolean;
  dynamicKeyDiscovery?: boolean;
  trustedDomains?: string[];
  allowOpenDiscovery?: boolean;
  maxCacheAgeMs?: number;
};

export type AcpVerificationOptions = {
  enabled?: boolean;
  bearerTokens?: string[];
  supportedApiVersions?: string[];
  webhookSecret?: string;
  requireApiVersionHeader?: boolean;
};

export type UcpDynamicProviderResolver = {
  isEnabled(): boolean;
  resolveProvider(
    profileUrl: string,
    requiredKid?: string,
  ): Promise<AgentBouncerPolicyBundle["providers"][number] | null>;
};

export type CallerCryptographicProof = {
  signatureInput: string | null;
  signatureSha256: string | null;
  jwkThumbprint: string | null;
  mandateTokenSha256: string | null;
};

export type AgentBouncerVerificationResult = {
  decisionId?: string;
  verifiedAt?: string;
  passports?: AgentPassportEvidence[];
  identityLayers?: ThreeLayerIdentityContext;
  callerProof?: CallerCryptographicProof;
  verified: boolean;
  allowed: boolean;
  reason: string | null;
  retryAfterSeconds?: number;
  detail?: string | null;
  decision?: AccessDecision;
  snapshot?: {
    bundleId: string;
    bundleSequence: string;
    fresh: boolean;
    bundleSha256?: string;
    bundleKeyId?: string;
    offlineUntil?: string;
  };
  checks?: AgentBouncerVerificationChecks;
  agent?: {
    type: "PROJECT_KEY" | "PROVIDER";
    provider?: string | null;
    providerSlug?: string | null;
    projectKey?: {
      id: string;
      name?: string | null;
      scopes?: string[];
    } | null;
    signatureAgent?: string | null;
    keyid?: string | null;
  } | null;
  provider?: {
    id: string;
    slug: string;
    name: string;
    kind?: string | null;
    tier?: string | null;
    status?: string | null;
    trusted?: boolean;
    isMultiTenant?: boolean;
    sybilResistance?: string | null;
    domainAgeDays?: number | null;
    trustScore?: number | null;
    abuseScore?: number | null;
    identityConfidence?: number | null;
    securityPosture?: number | null;
  } | null;
  request?: {
    method?: string;
    path?: string | null;
    protocol?: SignatureSubProtocol | "acp" | "oauth" | null;
    tag?: string | null;
    expectedTag?: string | null;
    action?: string | null;
    tool?: string | null;
    contentDigest?: string | null;
    contentDigestCovered?: boolean;
    signatureCreated?: number | null;
    signatureExpires?: number | null;
  };
  oauth?: AgentBouncerOAuthResult;
  hint?: AgentBouncerOAuthHint;
  policy?: {
    mode?: string;
    wouldBlockReason?: string | null;
    matchedRule?: AgentBouncerMatchedRule | null;
    defaultEffectApplied?: boolean;
  };
  risk?: {
    score: number;
    level: string;
  };
  tag?: string | null;
  expectedTag?: string | null;
  unverifiedSignature?: {
    signatureAgent: string | null;
    keyid: string | null;
    tag: string | null;
    reason: string;
  } | null;
};

export type AgentBouncerPolicyBundleSnapshot = {
  signedBundle: string;
  bundleId: string;
  bundleSequence: string;
  bundleSha256: string;
  bundleKeyId: string;
  offlineUntil: string;
  fresh: boolean;
};

export type AgentBouncerClientOptions = {
  apiKey: string;
  projectId: string;
  controlPlaneUrl?: string;
  bundleIssuer?: string;
  agentKitVerifier?: AgentKitVerifier;
  passportVerifiers?: CustomPassportVerifier[];
  ucp?: UcpVerificationOptions;
  acp?: AcpVerificationOptions;
  receiptSigningJwk?: Record<string, unknown>;
  trustedBundlePublicKeys: Record<string, Record<string, unknown>>;
  snapshotStore?: PolicySnapshotStore;
  syncMode?: "background" | "request";
  bootstrapSignedBundle?: string;
  publicOrigin?: string;
  syncIntervalMs?: number;
  threatDeltaIntervalMs?: number;
  maxOfflineMs?: number;
  maxBodyBytes?: number;
  telemetry?: boolean;
  telemetryFlushIntervalMs?: number;
  telemetryMaxEntries?: number;
  fetch?: typeof globalThis.fetch;
  onSyncError?: (error: unknown) => void;
  rateLimit?: {
    windowMs?: number;
    maxRequestsPerIp?: number;
    verifiedMaxRequestsPerIp?: number;
    maxRequestsPerPrincipal?: number;
    ipHeader?: string;
    store?: AgentBouncerRateLimitStore;
    trustProxyHeaders?: boolean;
  };
  replayStore?: {
    consume(digest: string, expiresAt: Date): Promise<boolean>;
  };
};

export type VerifyRequestOptions = {
  request: Request;
  targetUrl?: string;
  action?: string | null;
  tool?: string | null;
  expectedTag?: string | null;
  clientIp?: string | null;
  userToken?: string | null;
  forwardAuthorization?: boolean;
  requestedAmountMinor?: string | number | bigint | null;
  requestedCurrency?: string | null;
  requestedCartDigestSha256?: string | null;
  requestedArgumentsSha256?: string | null;
};

export type VerifyPayloadOptions = {
  url: string;
  method?: string;
  headers?: HeadersInit;
  bodyPresent?: boolean;
  bodyDigest?: string | null;
  signature?: string | null;
  signatureInput?: string | null;
  signatureAgent?: string | null;
  expectedTag?: string | null;
  action?: string | null;
  tool?: string | null;
  userToken?: string | null;
  requestedAmountMinor?: string | number | bigint | null;
  requestedCurrency?: string | null;
  requestedCartDigestSha256?: string | null;
  requestedArgumentsSha256?: string | null;
};

export type AgentPassportEvidence = {
  scheme: string;
  assertionType: string;
  source: "bundle" | "oauth" | "header";
  status: "verified" | "presented" | "invalid";
  issuer: string;
  subject: string | null;
  humanId?: string | null;
  score?: number | null;
  claims?: Record<string, unknown>;
};

export type AgentKitVerificationContext = {
  url: string;
  method: string;
  parsedPayload?: Record<string, unknown> | null;
  address?: string | null;
  chainId?: string | null;
  signatureType?: string | null;
  nonce?: string | null;
};

export type AgentKitVerifier = (
  headerValue: string,
  context: AgentKitVerificationContext,
) => Promise<{
  verified: boolean;
  walletAddress: string | null;
  chainId?: string | null;
  humanId?: string | null;
  reason?: string;
}>;

export type ReportAgentFeedbackOptions = {
  verification?: AgentBouncerVerificationResult;
  decisionId?: string | null;
  providerId?: string | null;
  providerSlug?: string | null;
  userId?: string | null;
  signal?: "positive" | "negative" | "abuse";
  rating?: 1 | 2 | 3 | 4 | 5;
  action?: string | null;
  tool?: string | null;
  reason?: string | null;
  metadata?: Record<string, unknown>;
};

export type ReportAgentFeedbackResult = {
  ok: boolean;
  eventId?: string | null;
  duplicate?: boolean;
  appliedDeltaTrust?: number;
  trustScore?: number | null;
};

export type PassportVerifierPluginContext = {
  headers: Headers;
  url: string;
  method: string;
  signatureAgent: string | null;
  signerJwkThumbprint: string | null;
  providerSlug: string | null;
  oauth: AgentBouncerOAuthResult;
};

export type CustomPassportVerifier = (
  context: PassportVerifierPluginContext,
) => Promise<AgentPassportEvidence | AgentPassportEvidence[] | null>;

export type ThreatSignalCategory =
  | "prompt_injection"
  | "chargeback_fraud"
  | "replay_attack"
  | "ssrf_tool_payload"
  | "credential_stuffing"
  | "mandate_tampering"
  | "abuse_report";

export type ThreatSignalSeverity = "low" | "medium" | "high" | "critical";

export type ReportThreatSignalOptions = {
  category: ThreatSignalCategory;
  severity?: ThreatSignalSeverity;
  verification?: AgentBouncerVerificationResult;
  receiptJws?: string | null;
  receiptId?: string | null;
  targetSignatureAgent?: string | null;
  targetKeyId?: string | null;
  targetPrincipalAnchorId?: string | null;
  targetMandateId?: string | null;
  tool?: string | null;
  reason?: string | null;
  httpProof?: {
    method: string;
    url: string;
    contentDigest?: string | null;
    signatureInput: string;
    signature: string;
  } | null;
};

export type ReportThreatSignalResult = {
  ok: boolean;
  signalId?: string | null;
  setJti?: string | null;
  proofVerified?: boolean;
  sanctionTriggered?: boolean;
  threatSequence?: string | null;
};

export type CreateStepUpApprovalOptions = {
  tool: string;
  jcsArgumentsSha256: string;
  actionSummary?: string | null;
  amountMinor?: string | number | null;
  currency?: string | null;
  cartDigestSha256?: string | null;
  merchantOrigin?: string | null;
  verification?: AgentBouncerVerificationResult;
  ttlSeconds?: number;
};

export type StepUpApprovalChallenge = {
  ok: boolean;
  stepUpCode: string;
  approvalUrl: string;
  expiresAt: string;
  expiresInSeconds: number;
};

export type StepUpApprovalPollResult = {
  ok: boolean;
  status: "PENDING" | "APPROVED" | "CONSUMED" | "EXPIRED";
  mandateJwt: string | null;
  mandateId: string | null;
  principalAnchorId: string | null;
  jcsArgumentsSha256?: string | null;
  tool?: string | null;
};

export type PasskeyStepUpMcpConfig = {
  enabled?: boolean;
  delivery?: "mcp_tool_result" | "jsonrpc_error";
  ttlSeconds?: number;
  extractContext?: (params: {
    tool: string;
    argumentsPayload: Record<string, unknown>;
  }) => {
    amountMinor?: string | number | null;
    currency?: string | null;
    cartDigestSha256?: string | null;
    actionSummary?: string | null;
  } | null;
};