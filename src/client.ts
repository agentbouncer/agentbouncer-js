// SDK/src/client.ts
import { PolicyBundleManager } from "./bundle-manager.js";
import { verifyRequestContentDigest } from "./digest.js";
import { AgentBouncerDeniedError } from "./errors.js";
import { collectInMemorySignatureHeaders } from "./headers.js";
import { verifyLocally } from "./local-verifier.js";
import { MemoryPolicySnapshotStore } from "./memory-snapshot-store.js";
import { extractClientIp, MemoryRateLimitStore, type AgentBouncerRateLimitStore } from "./rate-limit.js";
import { createAuditReceiptV2, type SignedAuditReceiptV2 } from "./receipts.js";
import { MemoryReplayStore } from "./replay-store.js";
import { TelemetryBuffer } from "./telemetry.js";
import type {
  AgentBouncerClientOptions,
  AgentBouncerPolicyBundleSnapshot,
  AgentBouncerVerificationResult,
  CreateStepUpApprovalOptions,
  CustomPassportVerifier,
  ReportAgentFeedbackOptions,
  ReportAgentFeedbackResult,
  ReportThreatSignalOptions,
  ReportThreatSignalResult,
  StepUpApprovalChallenge,
  StepUpApprovalPollResult,
  VerifyRequestOptions,
} from "./types.js";
import { UcpProfileResolver } from "./ucp-resolver.js";
import { createAcpPassportVerifier, createConstantTimeTokenMatcher } from "./verifiers.js";

const SDK_VERSION = "1.3.0";

const MANDATE_PASSTHROUGH_HEADERS = [
  "agent-intent-mandate",
  "verifiable-intent",
  "transaction-token",
  "txn-token",
] as const;

type LocalBlockedIpEntry = {
  expiresAtMs: number;
  blockedAtMs: number;
  bundleSequence: bigint;
};

export type PendingStepUpEntry = {
  stepUpCode: string;
  approvalUrl: string;
  expiresAt: string;
  expiresAtMs: number;
};

function extractBearer(value: string | null): string | null {
  if (!value) {
    return null;
  }

  const match = /^Bearer[ \t]+([^\s]+)$/i.exec(value);
  const token = match?.[1];

  if (token === undefined) {
    throw new Error("malformed_authorization");
  }

  return token;
}

function targetUrl(request: Request, explicit: string | undefined, publicOrigin: string | undefined) {
  if (explicit) {
    return explicit;
  }

  if (!publicOrigin) {
    return request.url;
  }

  const incoming = new URL(request.url);
  return new URL(publicOrigin).origin + incoming.pathname + incoming.search;
}

function collectVerificationAndMandateHeaders(requestHeaders: Headers): Headers {
  const merged = new Headers(collectInMemorySignatureHeaders(requestHeaders));
  for (const name of MANDATE_PASSTHROUGH_HEADERS) {
    const val = requestHeaders.get(name);
    if (val !== null && !merged.has(name)) {
      merged.set(name, val);
    }
  }
  return merged;
}

export class AgentBouncer {
  private readonly bundleManager: PolicyBundleManager;
  private readonly telemetry: TelemetryBuffer | null;
  private readonly replayStore;
  private readonly rateLimitStore: AgentBouncerRateLimitStore;
  private readonly ucpResolver: UcpProfileResolver;
  private readonly passportVerifiers: CustomPassportVerifier[];
  private readonly acpTokenMatcher: (token: string | null) => boolean;
  private readonly acpEnabled: boolean;
  private readonly localBlockedIps = new Map<string, LocalBlockedIpEntry>();
  private readonly pendingStepUps = new Map<string, PendingStepUpEntry>();
  private readonly controlPlane: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private closed = false;

  private constructor(private readonly options: AgentBouncerClientOptions) {
    if (!options.apiKey?.trim() || !options.projectId?.trim()) {
      throw new Error("api_key_and_project_id_required");
    }

    const fetchImplementation = options.fetch ?? globalThis.fetch;
    const controlPlane = (options.controlPlaneUrl ?? "https://app.agentbouncer.io").replace(/\/+$/, "");
    const controlUrl = new URL(controlPlane);

    if (
      controlUrl.protocol !== "https:" ||
      controlUrl.username ||
      controlUrl.password ||
      controlUrl.search ||
      controlUrl.hash
    ) {
      throw new Error("invalid_control_plane_url");
    }

    this.controlPlane = controlPlane;
    this.fetchImpl = fetchImplementation;
    this.replayStore = options.replayStore ?? new MemoryReplayStore();
    this.rateLimitStore = options.rateLimit?.store ?? new MemoryRateLimitStore();
    this.ucpResolver = new UcpProfileResolver({
      ucp: options.ucp,
      fetch: fetchImplementation,
    });

    this.acpEnabled =
      options.acp?.enabled === true || (options.acp?.bearerTokens?.length ?? 0) > 0;
    this.acpTokenMatcher = createConstantTimeTokenMatcher(options.acp?.bearerTokens ?? []);

    const builtInVerifiers: CustomPassportVerifier[] = [];
    if (this.acpEnabled) {
      builtInVerifiers.push(createAcpPassportVerifier(options.acp));
    }
    this.passportVerifiers = [...builtInVerifiers, ...(options.passportVerifiers ?? [])];

    this.bundleManager = new PolicyBundleManager({
      apiKey: options.apiKey.trim(),
      projectId: options.projectId,
      bundleIssuer: options.bundleIssuer ?? controlPlane,
      bundleUrl: `${controlPlane}/api/v1/policy-bundle`,
      threatDeltaUrl: `${controlPlane}/api/v1/threats/delta`,
      threatDeltaIntervalMs: options.threatDeltaIntervalMs ?? 15_000,
      trustedBundlePublicKeys: options.trustedBundlePublicKeys,
      snapshotStore: options.snapshotStore ?? new MemoryPolicySnapshotStore(),
      syncMode: options.syncMode ?? "background",
      bootstrapSignedBundle: options.bootstrapSignedBundle,
      syncIntervalMs: options.syncIntervalMs ?? 30_000,
      maxOfflineMs: options.maxOfflineMs ?? 24 * 60 * 60 * 1000,
      fetch: fetchImplementation,
      onSyncError: options.onSyncError,
    });

    this.telemetry =
      options.telemetry === true
        ? new TelemetryBuffer({
            apiKey: options.apiKey.trim(),
            telemetryUrl: `${controlPlane}/api/v1/telemetry/batch`,
            flushIntervalMs: options.telemetryFlushIntervalMs ?? 5000,
            maxEntries: options.telemetryMaxEntries ?? 500,
            fetch: fetchImplementation,
            sdkVersion: SDK_VERSION,
          })
        : null;
  }

  static async create(options: AgentBouncerClientOptions) {
    const client = new AgentBouncer(options);

    try {
      await client.bundleManager.start();
      client.telemetry?.start();
      return client;
    } catch (error) {
      await client.bundleManager.close();
      throw error;
    }
  }

  async refreshPolicies() {
    await this.bundleManager.refresh();
  }

  async refreshThreatDelta() {
    await this.bundleManager.refreshThreatDelta();
  }

  getPolicyBundleSnapshot(): AgentBouncerPolicyBundleSnapshot {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }
    const snap = this.bundleManager.getSnapshot();
    return {
      signedBundle: snap.signedBundle,
      bundleId: snap.bundle.bundleId,
      bundleSequence: snap.bundle.bundleSequence,
      bundleSha256: snap.bundleSha256,
      bundleKeyId: snap.bundleKeyId,
      offlineUntil: snap.bundle.offlineUntil,
      fresh: snap.fresh,
    };
  }

  getPendingStepUpInternal(operationKey: string): PendingStepUpEntry | null {
    const entry = this.pendingStepUps.get(operationKey);
    if (!entry) return null;
    if (entry.expiresAtMs <= Date.now()) {
      this.pendingStepUps.delete(operationKey);
      return null;
    }
    return entry;
  }

  setPendingStepUpInternal(operationKey: string, entry: PendingStepUpEntry) {
    if (this.pendingStepUps.size >= 10_000) {
      const now = Date.now();
      for (const [k, v] of this.pendingStepUps) {
        if (v.expiresAtMs <= now) this.pendingStepUps.delete(k);
      }
      if (this.pendingStepUps.size >= 10_000) {
        const oldest = this.pendingStepUps.keys().next().value;
        if (oldest !== undefined) this.pendingStepUps.delete(oldest);
      }
    }
    this.pendingStepUps.set(operationKey, entry);
  }

  deletePendingStepUpInternal(operationKey: string) {
    this.pendingStepUps.delete(operationKey);
  }

  async createStepUpApproval(options: CreateStepUpApprovalOptions): Promise<StepUpApprovalChallenge> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const v = options.verification;
    const payload = {
      tool: options.tool,
      jcsArgumentsSha256: options.jcsArgumentsSha256,
      actionSummary: options.actionSummary ?? null,
      amountMinor: options.amountMinor != null ? String(options.amountMinor) : null,
      currency: options.currency ?? null,
      cartDigestSha256: options.cartDigestSha256 ?? null,
      merchantOrigin: options.merchantOrigin ?? this.options.publicOrigin ?? null,
      runnerSignatureAgent: v?.identityLayers?.runner.signatureAgent ?? v?.agent?.signatureAgent ?? null,
      runnerKeyId: v?.identityLayers?.runner.keyId ?? v?.agent?.keyid ?? null,
      runnerJwkThumbprint: v?.identityLayers?.runner.jwkThumbprint ?? v?.callerProof?.jwkThumbprint ?? null,
      ttlSeconds: options.ttlSeconds,
    };

    const response = await this.fetchImpl(`${this.controlPlane}/api/v1/step-up/create`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${this.options.apiKey.trim()}`,
        "user-agent": `@agentbouncer/sdk/${SDK_VERSION}`,
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(6_000),
    });

    const body = (await response.json().catch(() => null)) as
      | (StepUpApprovalChallenge & { error?: string })
      | null;

    if (!response.ok || !body?.ok || !body.stepUpCode || !body.approvalUrl) {
      throw new Error(body?.error ?? `step_up_create_failed:${response.status}`);
    }

    return body;
  }

  async pollStepUpApproval(
    stepUpCode: string,
    options?: { consume?: boolean },
  ): Promise<StepUpApprovalPollResult> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const consumeQs = options?.consume ? "?consume=1" : "";
    const response = await this.fetchImpl(
      `${this.controlPlane}/api/v1/step-up/${encodeURIComponent(stepUpCode)}/status${consumeQs}`,
      {
        method: "GET",
        headers: {
          accept: "application/json",
          authorization: `Bearer ${this.options.apiKey.trim()}`,
          "user-agent": `@agentbouncer/sdk/${SDK_VERSION}`,
        },
        redirect: "error",
        signal: AbortSignal.timeout(5_000),
      },
    );

    const body = (await response.json().catch(() => null)) as
      | (StepUpApprovalPollResult & { error?: string })
      | null;

    if (!response.ok || !body?.ok) {
      throw new Error(body?.error ?? `step_up_poll_failed:${response.status}`);
    }

    return body;
  }

  createAuditReceipt(params: {
    verification: AgentBouncerVerificationResult;
    tool: string;
    argumentsPayload: unknown;
    mcpMethod?: string;
    idempotencyKey?: string | null;
    merchantOrigin?: string | null;
    signingPrivateJwk?: Record<string, unknown> | null;
  }): SignedAuditReceiptV2 {
    const v = params.verification;
    const layers = v.identityLayers ?? {
      runner: {
        kind: "unverified",
        runnerId: v.provider?.id ?? null,
        slug: v.provider?.slug ?? null,
        signatureAgent: v.agent?.signatureAgent ?? null,
        keyId: v.agent?.keyid ?? null,
        jwkThumbprint: v.callerProof?.jwkThumbprint ?? null,
        protocol: v.request?.protocol ?? null,
        isMultiTenantPlatform: Boolean(v.provider?.isMultiTenant),
        runnerTier: "UNVERIFIED",
        securityPosture: 0,
      },
      principal: {
        kind: "anonymous",
        anchorId: null,
        issuer: null,
        subject: null,
        domainAgeDays: null,
        sybilResistance: "NONE",
        principalTrustScore: 0,
        principalAbuseScore: 0,
        sanctioned: false,
      },
      intentMandate: {
        present: false,
        verified: false,
        kind: null,
        mandateId: null,
        mandateTokenSha256: null,
        popBoundToRunner: false,
        constraints: null,
        constraintCheck: "not_applicable",
        violationReason: null,
      },
    };

    return createAuditReceiptV2({
      decisionId: v.decisionId ?? null,
      issuedAt: v.verifiedAt,
      merchantOrigin: params.merchantOrigin ?? this.options.publicOrigin ?? null,
      protocol: v.request?.protocol ?? "unverified",
      mcpMethod: params.mcpMethod ?? "tools/call",
      tool: params.tool,
      idempotencyKey: params.idempotencyKey ?? null,
      argumentsPayload: params.argumentsPayload,
      contentDigest: v.request?.contentDigest ?? null,
      contentDigestCovered: v.request?.contentDigestCovered ?? false,
      identityLayers: layers,
      callerSignatureInput: v.callerProof?.signatureInput ?? null,
      callerSignatureSha256: v.callerProof?.signatureSha256 ?? null,
      bundleId: v.snapshot?.bundleId ?? null,
      bundleSha256: v.snapshot?.bundleSha256 ?? null,
      signingPrivateJwk: params.signingPrivateJwk ?? this.options.receiptSigningJwk ?? null,
    });
  }

  private resolveOAuthUserToken(rawBearer: string | null, headers: Headers): string | null {
    if (!rawBearer) return null;
    if (this.acpEnabled) {
      if (this.acpTokenMatcher(rawBearer)) {
        return null;
      }
      if (
        headers.has("api-version") &&
        (this.options.acp?.bearerTokens?.length ?? 0) > 0 &&
        rawBearer.split(".").length !== 3
      ) {
        return null;
      }
    }
    return rawBearer;
  }

  private reportBlockedIp(
    ip: string,
    reason: string,
    autoBlockMinutes: number,
    currentBundleSequence: string,
  ) {
    if (autoBlockMinutes <= 0) return;

    const now = Date.now();
    const expiresAtMs = now + autoBlockMinutes * 60_000;
    const existing = this.localBlockedIps.get(ip);

    if (existing && existing.expiresAtMs > now + 10_000) return;

    this.localBlockedIps.set(ip, {
      expiresAtMs,
      blockedAtMs: now,
      bundleSequence: BigInt(currentBundleSequence),
    });

    if (this.localBlockedIps.size > 5000) {
      for (const [k, entry] of this.localBlockedIps) {
        if (entry.expiresAtMs <= now) this.localBlockedIps.delete(k);
      }
    }

    if (this.options.syncMode === "request") {
      return;
    }

    void this.fetchImpl(`${this.controlPlane}/api/v1/ddos/report-block`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${this.options.apiKey.trim()}`,
      },
      body: JSON.stringify({ ip, reason, durationMinutes: autoBlockMinutes }),
      signal: AbortSignal.timeout(5_000),
    }).catch(() => {});
  }

  async verify(options: VerifyRequestOptions): Promise<AgentBouncerVerificationResult> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const url = targetUrl(options.request, options.targetUrl, this.options.publicOrigin);
    await this.bundleManager.refreshForRequest();
    let snapshot;

    try {
      snapshot = this.bundleManager.getSnapshot();
    } catch {
      return this.record({
        verified: false,
        allowed: false,
        reason: "policy_snapshot_unavailable",
        checks: { policy: "blocked" },
      });
    }

    const record = (result: AgentBouncerVerificationResult) => {
      const wouldBlock = !result.allowed;
      const isDdosBlock = result.reason === "ip_blocked" || result.reason === "rate_limit_exceeded";
      const monitorOnly = snapshot.bundle.project.policyMode === "MONITOR_ONLY" && !isDdosBlock;

      const normalized: AgentBouncerVerificationResult = {
        ...result,
        allowed: monitorOnly ? true : result.allowed,
        reason: monitorOnly ? null : result.reason,
        request: result.request ?? {
          method: options.request.method,
          path: new URL(url).pathname,
          action: options.action ?? null,
          tool: options.tool ?? null,
          expectedTag: options.expectedTag ?? null,
          tag: null,
        },
        policy: {
          ...result.policy,
          mode: snapshot.bundle.project.policyMode,
          wouldBlockReason: wouldBlock
            ? (result.reason ?? result.policy?.wouldBlockReason ?? "access_denied")
            : null,
        },
        checks: {
          ...result.checks,
          policy:
            monitorOnly && wouldBlock
              ? "monitor_only"
              : (result.checks?.policy ?? (result.allowed ? "matched" : "blocked")),
        },
      };

      if (monitorOnly) {
        delete normalized.hint;
      }

      return this.record(normalized);
    };

    const bundleDdos = snapshot.bundle.project.ddos;
    const rlOverride = this.options.rateLimit;
    const ddosEnabled = rlOverride !== undefined ? true : (bundleDdos?.enabled ?? false);

    const windowMs = rlOverride?.windowMs ?? (bundleDdos?.windowSeconds ?? 60) * 1000;
    const anonLimit = rlOverride?.maxRequestsPerIp ?? bundleDdos?.maxRequestsPerIp ?? 60;
    const ceilingLimit = Math.max(
      anonLimit,
      rlOverride?.verifiedMaxRequestsPerIp ?? bundleDdos?.verifiedMaxRequestsPerIp ?? 300,
    );
    const principalLimit = rlOverride?.maxRequestsPerPrincipal ?? null;
    const autoBlockMinutes = bundleDdos?.autoBlockMinutes ?? 0;

    const clientIp =
      ddosEnabled || (bundleDdos?.blockedIps.length ?? 0) > 0
        ? (options.clientIp?.trim() ||
          extractClientIp(
            options.request.headers,
            rlOverride?.ipHeader,
            rlOverride?.trustProxyHeaders === true,
          ))
        : null;

    if (clientIp) {
      const now = Date.now();
      const localEntry = this.localBlockedIps.get(clientIp);

      if (localEntry !== undefined && localEntry.expiresAtMs <= now) {
        this.localBlockedIps.delete(clientIp);
      }

      const activeLocal = localEntry !== undefined && localEntry.expiresAtMs > now ? localEntry : undefined;
      const isBlockedInBundle = bundleDdos?.blockedIps.includes(clientIp) ?? false;

      const clearedByNewerBundle =
        activeLocal !== undefined &&
        !isBlockedInBundle &&
        this.options.syncMode !== "request" &&
        snapshot.fresh &&
        BigInt(snapshot.bundle.bundleSequence) > activeLocal.bundleSequence &&
        Date.parse(snapshot.bundle.generatedAt) > activeLocal.blockedAtMs + 5_000;

      if (clearedByNewerBundle) {
        this.localBlockedIps.delete(clientIp);
      } else if (isBlockedInBundle || activeLocal !== undefined) {
        const retryAfter =
          activeLocal !== undefined ? Math.max(1, Math.ceil((activeLocal.expiresAtMs - now) / 1000)) : 60;

        return record({
          verified: false,
          allowed: false,
          reason: "ip_blocked",
          retryAfterSeconds: retryAfter,
          checks: { rateLimit: "blocked", policy: "blocked" },
        });
      }
    }

    const hasCandidateSignature =
      options.request.headers.has("signature") && options.request.headers.has("signature-input");

    if (ddosEnabled && clientIp && !hasCandidateSignature) {
      const preDecision = await this.rateLimitStore.consume(`ceil:${clientIp}`, ceilingLimit, windowMs);

      if (!preDecision.allowed) {
        this.reportBlockedIp(
          clientIp,
          "rate_limit_ceiling_exceeded",
          autoBlockMinutes,
          snapshot.bundle.bundleSequence,
        );

        return record({
          verified: false,
          allowed: false,
          reason: "rate_limit_exceeded",
          retryAfterSeconds: preDecision.retryAfterSeconds,
          checks: { rateLimit: "exceeded", policy: "blocked" },
        });
      }
    }

    const enforceFailedCandidateLimits = async (): Promise<AgentBouncerVerificationResult | null> => {
      if (!ddosEnabled || !clientIp || !hasCandidateSignature) return null;
      const ceilRes = await this.rateLimitStore.consume(`ceil:${clientIp}`, ceilingLimit, windowMs);
      if (!ceilRes.allowed) {
        this.reportBlockedIp(
          clientIp,
          "rate_limit_ceiling_exceeded",
          autoBlockMinutes,
          snapshot.bundle.bundleSequence,
        );
        return record({
          verified: false,
          allowed: false,
          reason: "rate_limit_exceeded",
          retryAfterSeconds: ceilRes.retryAfterSeconds,
          checks: { rateLimit: "exceeded", policy: "blocked" },
        });
      }
      const anonRes = await this.rateLimitStore.consume(`anon:${clientIp}`, anonLimit, windowMs);
      if (!anonRes.allowed) {
        this.reportBlockedIp(
          clientIp,
          "unverified_rate_limit_exceeded",
          autoBlockMinutes,
          snapshot.bundle.bundleSequence,
        );
        return record({
          verified: false,
          allowed: false,
          reason: "rate_limit_exceeded",
          retryAfterSeconds: anonRes.retryAfterSeconds,
          checks: { rateLimit: "exceeded", policy: "blocked" },
        });
      }
      return null;
    };

    let digest;

    try {
      digest = await verifyRequestContentDigest(options.request, this.options.maxBodyBytes ?? 1024 * 1024);
    } catch {
      const rlBlocked = await enforceFailedCandidateLimits();
      if (rlBlocked) return rlBlocked;
      return record({
        verified: false,
        allowed: false,
        reason: "request_body_verification_failed",
        checks: { contentDigest: "invalid", policy: "blocked" },
      });
    }

    if (digest.present && digest.valid !== true) {
      const rlBlocked = await enforceFailedCandidateLimits();
      if (rlBlocked) return rlBlocked;
      return record({
        verified: false,
        allowed: false,
        reason: "content_digest_mismatch",
        checks: { contentDigest: "invalid", policy: "blocked" },
      });
    }

    let userToken: string | null;

    try {
      const extracted =
        options.userToken !== undefined
          ? options.userToken
          : options.forwardAuthorization === false
            ? null
            : extractBearer(options.request.headers.get("authorization"));
      userToken = this.resolveOAuthUserToken(extracted, options.request.headers);
    } catch {
      const rlBlocked = await enforceFailedCandidateLimits();
      if (rlBlocked) return rlBlocked;
      return record({
        verified: false,
        allowed: false,
        reason: "malformed_authorization",
        checks: { oauth: "invalid", policy: "blocked" },
      });
    }

    const result = await verifyLocally({
      bundle: snapshot.bundle,
      snapshotFresh: snapshot.fresh,
      replayStore: this.replayStore,
      agentKitVerifier: this.options.agentKitVerifier,
      passportVerifiers: this.passportVerifiers,
      ucpResolver: this.ucpResolver,
      snapshotMeta: { bundleSha256: snapshot.bundleSha256, bundleKeyId: snapshot.bundleKeyId },
      payload: {
        url,
        method: options.request.method,
        headers: collectVerificationAndMandateHeaders(options.request.headers),
        bodyPresent: options.request.body !== null,
        bodyDigest: digest.valid === true ? digest.contentDigest : null,
        action: options.action ?? null,
        tool: options.tool ?? null,
        expectedTag: options.expectedTag ?? null,
        userToken,
        requestedAmountMinor: options.requestedAmountMinor,
        requestedCurrency: options.requestedCurrency,
        requestedCartDigestSha256: options.requestedCartDigestSha256,
        requestedArgumentsSha256: options.requestedArgumentsSha256,
      },
    });

    if (ddosEnabled && principalLimit !== null && principalLimit > 0 && result.verified) {
      const anchorId = result.identityLayers?.principal.anchorId ?? null;
      const isMultiTenantRunner = result.identityLayers?.runner.isMultiTenantPlatform === true;
      const principalBucket = anchorId
        ? `prin:${anchorId}`
        : isMultiTenantRunner
          ? `anon_cloud:${result.identityLayers?.runner.slug ?? "cloud"}:${clientIp ?? "shared"}`
          : null;

      if (principalBucket) {
        const prinDecision = await this.rateLimitStore.consume(principalBucket, principalLimit, windowMs);
        if (!prinDecision.allowed) {
          return record({
            ...result,
            allowed: false,
            reason: "rate_limit_exceeded",
            retryAfterSeconds: prinDecision.retryAfterSeconds,
            checks: { ...result.checks, rateLimit: "exceeded", policy: "blocked" },
          });
        }
      }
    }

    const isVerifiedTier1GreenCorridor = result.verified && result.provider?.tier === "TIER_1";

    if (ddosEnabled && clientIp && hasCandidateSignature && !isVerifiedTier1GreenCorridor) {
      const deferredCeil = await this.rateLimitStore.consume(`ceil:${clientIp}`, ceilingLimit, windowMs);
      if (!deferredCeil.allowed) {
        this.reportBlockedIp(
          clientIp,
          "rate_limit_ceiling_exceeded",
          autoBlockMinutes,
          snapshot.bundle.bundleSequence,
        );
        return record({
          ...result,
          allowed: false,
          reason: "rate_limit_exceeded",
          retryAfterSeconds: deferredCeil.retryAfterSeconds,
          checks: { ...result.checks, rateLimit: "exceeded", policy: "blocked" },
        });
      }
    }

    if (ddosEnabled && clientIp && !result.verified) {
      const anonDecision = await this.rateLimitStore.consume(`anon:${clientIp}`, anonLimit, windowMs);

      if (!anonDecision.allowed) {
        this.reportBlockedIp(
          clientIp,
          "unverified_rate_limit_exceeded",
          autoBlockMinutes,
          snapshot.bundle.bundleSequence,
        );

        return record({
          ...result,
          allowed: false,
          reason: "rate_limit_exceeded",
          retryAfterSeconds: anonDecision.retryAfterSeconds,
          checks: { ...result.checks, rateLimit: "exceeded", policy: "blocked" },
        });
      }
    }

    return record(result);
  }

  async verifyBatchOperationInternal(
    options: VerifyRequestOptions & { alreadyVerifiedFirstResult: AgentBouncerVerificationResult },
  ): Promise<AgentBouncerVerificationResult> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const url = targetUrl(options.request, options.targetUrl, this.options.publicOrigin);

    let snapshot;

    try {
      snapshot = this.bundleManager.getSnapshot();
    } catch {
      return this.record({
        verified: false,
        allowed: false,
        reason: "policy_snapshot_unavailable",
        checks: { policy: "blocked" },
      });
    }

    let userToken: string | null = null;

    try {
      const extracted =
        options.userToken !== undefined
          ? options.userToken
          : options.forwardAuthorization !== false
            ? extractBearer(options.request.headers.get("authorization"))
            : null;
      userToken = this.resolveOAuthUserToken(extracted, options.request.headers);
    } catch {
      return this.record({
        verified: false,
        allowed: false,
        reason: "malformed_authorization",
        checks: { oauth: "invalid", policy: "blocked" },
      });
    }

    const verifiedDigest = options.alreadyVerifiedFirstResult.request?.contentDigest ?? null;

    const result = await verifyLocally({
      bundle: snapshot.bundle,
      snapshotFresh: snapshot.fresh,
      snapshotMeta: {
        bundleSha256: snapshot.bundleSha256,
        bundleKeyId: snapshot.bundleKeyId,
      },
      replayStore: {
        async consume() {
          return true;
        },
      },
      agentKitVerifier: this.options.agentKitVerifier,
      passportVerifiers: this.passportVerifiers,
      ucpResolver: this.ucpResolver,
      payload: {
        url,
        method: options.request.method,
        headers: collectVerificationAndMandateHeaders(options.request.headers),
        bodyPresent: options.request.body !== null,
        bodyDigest: verifiedDigest,
        action: options.action ?? null,
        tool: options.tool ?? null,
        expectedTag: options.expectedTag ?? null,
        userToken,
        requestedAmountMinor: options.requestedAmountMinor,
        requestedCurrency: options.requestedCurrency,
        requestedCartDigestSha256: options.requestedCartDigestSha256,
        requestedArgumentsSha256: options.requestedArgumentsSha256,
      },
    });

    const rlOverride = this.options.rateLimit;
    const bundleDdos = snapshot.bundle.project.ddos;
    const ddosEnabled = rlOverride !== undefined ? true : (bundleDdos?.enabled ?? false);
    const principalLimit = rlOverride?.maxRequestsPerPrincipal ?? null;
    const windowMs = rlOverride?.windowMs ?? (bundleDdos?.windowSeconds ?? 60) * 1000;

    if (ddosEnabled && principalLimit !== null && principalLimit > 0 && result.verified) {
      const anchorId = result.identityLayers?.principal.anchorId ?? null;
      const isMultiTenantRunner = result.identityLayers?.runner.isMultiTenantPlatform === true;
      const principalBucket = anchorId
        ? `prin:${anchorId}`
        : isMultiTenantRunner
          ? `anon_cloud:${result.identityLayers?.runner.slug ?? "cloud"}:batch`
          : null;

      if (principalBucket) {
        const prinDecision = await this.rateLimitStore.consume(principalBucket, principalLimit, windowMs);
        if (!prinDecision.allowed) {
          return this.record({
            ...result,
            allowed: false,
            reason: "rate_limit_exceeded",
            retryAfterSeconds: prinDecision.retryAfterSeconds,
            checks: { ...result.checks, rateLimit: "exceeded", policy: "blocked" },
          });
        }
      }
    }

    const monitorOnly = snapshot.bundle.project.policyMode === "MONITOR_ONLY";
    const wouldBlock = !result.allowed;
    const normalized: AgentBouncerVerificationResult = {
      ...result,
      allowed: monitorOnly ? true : result.allowed,
      reason: monitorOnly ? null : result.reason,
      request: result.request ?? {
        method: options.request.method,
        path: new URL(url).pathname,
        action: options.action ?? null,
        tool: options.tool ?? null,
        expectedTag: options.expectedTag ?? null,
        tag: null,
      },
      policy: {
        ...result.policy,
        mode: snapshot.bundle.project.policyMode,
        wouldBlockReason: wouldBlock ? (result.reason ?? "access_denied") : null,
      },
      checks: {
        ...result.checks,
        policy:
          monitorOnly && wouldBlock
            ? "monitor_only"
            : (result.checks?.policy ?? (result.allowed ? "matched" : "blocked")),
      },
    };

    if (monitorOnly) {
      delete normalized.hint;
    }

    return this.record(normalized);
  }

  private record(result: AgentBouncerVerificationResult) {
    this.telemetry?.record(result);
    return result;
  }

  async require(options: VerifyRequestOptions) {
    const result = await this.verify(options);

    if (!result.allowed) {
      throw new AgentBouncerDeniedError(result);
    }

    return result;
  }

  async reportFeedback(options: ReportAgentFeedbackOptions): Promise<ReportAgentFeedbackResult> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const v = options.verification;
    const primaryPassport = v?.passports?.find((p) => p.status === "verified") ?? v?.passports?.[0] ?? null;

    const payload = {
      decisionId: options.decisionId ?? v?.decisionId ?? null,
      providerId: options.providerId ?? v?.provider?.id ?? null,
      providerSlug: options.providerSlug ?? v?.provider?.slug ?? v?.agent?.providerSlug ?? null,
      principalAnchorId: v?.identityLayers?.principal.anchorId ?? null,
      userId: options.userId ?? v?.oauth?.sub ?? primaryPassport?.humanId ?? null,
      signal: options.signal ?? null,
      rating: options.rating ?? null,
      action: options.action ?? v?.request?.action ?? null,
      tool: options.tool ?? v?.request?.tool ?? null,
      reason: options.reason ?? null,
      callerProof: v?.callerProof ?? undefined,
      passport: primaryPassport
        ? {
            scheme: primaryPassport.scheme,
            status: primaryPassport.status,
            issuer: primaryPassport.issuer,
            subject: primaryPassport.subject,
            humanId: primaryPassport.humanId ?? null,
          }
        : null,
      metadata: options.metadata ?? undefined,
    };

    const response = await this.fetchImpl(`${this.controlPlane}/api/v1/feedback`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${this.options.apiKey.trim()}`,
        "user-agent": `@agentbouncer/sdk/${SDK_VERSION}`,
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(8_000),
    });

    const body = (await response.json().catch(() => null)) as
      | (ReportAgentFeedbackResult & { error?: string })
      | null;

    if (!response.ok || !body?.ok) {
      throw new Error(body?.error ?? `feedback_failed:${response.status}`);
    }

    return body;
  }

  async reportThreatSignal(options: ReportThreatSignalOptions): Promise<ReportThreatSignalResult> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    const v = options.verification;
    const payload = {
      category: options.category,
      severity: options.severity ?? "high",
      decisionId: v?.decisionId ?? null,
      receiptId: options.receiptId ?? null,
      receiptJws: options.receiptJws ?? null,
      providerId: v?.provider?.id ?? null,
      targetSignatureAgent:
        options.targetSignatureAgent ??
        v?.identityLayers?.runner.signatureAgent ??
        v?.agent?.signatureAgent ??
        null,
      targetKeyId:
        options.targetKeyId ??
        v?.identityLayers?.runner.keyId ??
        v?.agent?.keyid ??
        null,
      targetPrincipalAnchorId:
        options.targetPrincipalAnchorId ??
        v?.identityLayers?.principal.anchorId ??
        null,
      targetMandateId:
        options.targetMandateId ??
        v?.identityLayers?.intentMandate.mandateId ??
        null,
      tool: options.tool ?? v?.request?.tool ?? null,
      reason: options.reason ?? null,
      callerProof: v?.callerProof ?? undefined,
      httpProof: options.httpProof ?? undefined,
    };

    const response = await this.fetchImpl(`${this.controlPlane}/api/v1/threats/report`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${this.options.apiKey.trim()}`,
        "user-agent": `@agentbouncer/sdk/${SDK_VERSION}`,
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: AbortSignal.timeout(8_000),
    });

    const body = (await response.json().catch(() => null)) as
      | (ReportThreatSignalResult & { error?: string })
      | null;

    if (!response.ok || !body?.ok) {
      throw new Error(body?.error ?? `threat_report_failed:${response.status}`);
    }

    return body;
  }

  async flushTelemetry(): Promise<void> {
    if (this.closed) {
      throw new Error("agentbouncer_closed");
    }

    await this.telemetry?.flushBuffered();
  }

  async close() {
    if (this.closed) {
      return;
    }

    this.closed = true;
    await this.bundleManager.close();

    if (!this.telemetry) {
      return;
    }

    let timer: ReturnType<typeof setTimeout> | undefined;

    try {
      await Promise.race([
        this.telemetry.close().catch(() => {}),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, 2000);
        }),
      ]);
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }
}

export function createAgentBouncer(options: AgentBouncerClientOptions) {
  return AgentBouncer.create(options);
}