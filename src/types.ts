//SDK/src/types.ts
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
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

export type AgentBouncerVerificationResult = {
  decisionId?: string;
  verifiedAt?: string;
  passports?: AgentPassportEvidence[];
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
    trustScore?: number | null;
    abuseScore?: number | null;
    identityConfidence?: number | null;
    securityPosture?: number | null;
  } | null;
  request?: {
    method?: string;
    path?: string | null;
    protocol?: "web-bot-auth" | "google_ucp" | "ucp" | "acp" | "oauth" | null;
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
  trustedBundlePublicKeys: Record<string, Record<string, unknown>>;
  snapshotStore?: PolicySnapshotStore;
  syncMode?: "background" | "request";
  bootstrapSignedBundle?: string;
  publicOrigin?: string;
  syncIntervalMs?: number;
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