//SDK/src/bundle-manager.ts
import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import { createHash } from "node:crypto";
import { getCompiledBundleIndex } from "./bundle-index.js";
import { BundleSchema, PublicJwkSchema, ThreatDeltaPayloadSchema } from "./contracts.js";
import type { PolicyBundle, ThreatDeltaPayload } from "./contracts.js";
import type { PolicySnapshotStore } from "./snapshot-store.js";
import { readLimitedJson } from "./read-limited-json.js";

export type PolicyBundleManagerOptions = {
  apiKey: string;
  projectId: string;
  bundleIssuer: string;
  bundleUrl: string;
  threatDeltaUrl?: string;
  threatDeltaIntervalMs?: number;
  trustedBundlePublicKeys: Record<string, Record<string, unknown>>;
  snapshotStore: PolicySnapshotStore;
  syncMode: "background" | "request";
  bootstrapSignedBundle?: string;
  syncIntervalMs: number;
  maxOfflineMs: number;
  fetch: typeof globalThis.fetch;
  onSyncError?: (error: unknown) => void;
};

function normalizeTrustedBundleKeys(
  raw: unknown,
): Record<string, Record<string, unknown>> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("invalid_trusted_bundle_public_keys_format: expected a { [kid]: publicJwk } map");
  }

  const record = raw as Record<string, unknown>;

  if ("kty" in record && typeof record.kty === "string") {
    const rawKid = record.kid;
    if (typeof rawKid === "string" && rawKid.trim()) {
      return { [rawKid.trim()]: record };
    }
    throw new Error(
      "invalid_trusted_bundle_public_keys_format: single JWK passed without 'kid'; expected { [kid]: publicJwk }",
    );
  }

  if (Object.keys(record).length === 0) {
    throw new Error("invalid_trusted_bundle_public_keys_format: trustedBundlePublicKeys map is empty");
  }

  return raw as Record<string, Record<string, unknown>>;
}

export class PolicyBundleManager {
  private bundle: PolicyBundle | null = null;
  private signedBundle: string | null = null;
  private etag: string | null = null;
  private threatEtag: string | null = null;
  private threatSequence = 0n;
  private latestThreatDelta: ThreatDeltaPayload | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private threatTimer: ReturnType<typeof setInterval> | null = null;
  private refreshPromise: Promise<void> | null = null;
  private threatRefreshPromise: Promise<void> | null = null;
  private nextRefreshAt = 0;
  private started = false;
  private closed = false;
  private readonly abort = new AbortController();
  private readonly trustedKeys: Record<string, Record<string, unknown>>;
  private bundleSha256: string | null = null;
  private bundleKeyId: string | null = null;

  constructor(private readonly options: PolicyBundleManagerOptions) {
    if (
      !Number.isFinite(options.syncIntervalMs) ||
      options.syncIntervalMs < 1000 ||
      !Number.isFinite(options.maxOfflineMs) ||
      options.maxOfflineMs <= 0
    ) {
      throw new Error("invalid_bundle_manager_options");
    }
    this.trustedKeys = normalizeTrustedBundleKeys(options.trustedBundlePublicKeys);
  }

  private report(error: unknown) {
    try {
      this.options.onSyncError?.(error);
    } catch {}
  }

  private async verifyEd25519JwsPayload(
    signed: string,
    expectedTyp: string,
    maxBytes: number,
  ): Promise<{ payloadText: string; kid: string }> {
    if (Buffer.byteLength(signed, "utf8") > maxBytes) {
      throw new Error("snapshot_too_large");
    }

    const header = decodeProtectedHeader(signed);

    if (
      header.alg !== "EdDSA" ||
      header.typ !== expectedTyp ||
      typeof header.kid !== "string" ||
      !Object.hasOwn(this.trustedKeys, header.kid)
    ) {
      throw new Error("untrusted_bundle_signing_key");
    }

    const jwk = PublicJwkSchema.parse(this.trustedKeys[header.kid]);

    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
      throw new Error("invalid_bundle_public_key");
    }

    const key = await importJWK(jwk, "EdDSA");
    const verified = await compactVerify(signed, key, {
      algorithms: ["EdDSA"],
    });

    return {
      payloadText: new TextDecoder("utf-8", { fatal: true }).decode(verified.payload),
      kid: header.kid,
    };
  }

  private async validate(
    signed: string,
    options?: { checkRollback?: boolean },
  ): Promise<{ bundle: PolicyBundle; kid: string }> {
    const checkRollback = options?.checkRollback ?? true;
    const { payloadText, kid } = await this.verifyEd25519JwsPayload(
      signed,
      "agentbouncer-policy-bundle+jws",
      32 * 1024 * 1024,
    );

    const bundle = BundleSchema.parse(JSON.parse(payloadText));

    if (bundle.issuer !== this.options.bundleIssuer || bundle.projectId !== this.options.projectId) {
      throw new Error("bundle_context_mismatch");
    }

    if (Date.parse(bundle.generatedAt) > Date.now() + 30_000) {
      throw new Error("bundle_generated_in_future");
    }

    if (checkRollback && this.bundle) {
      const previous = BigInt(this.bundle.bundleSequence);
      const incoming = BigInt(bundle.bundleSequence);

      if (incoming < previous) {
        throw new Error("bundle_rollback_detected");
      }

      if (incoming === previous && signed !== this.signedBundle) {
        throw new Error("bundle_sequence_conflict");
      }
    }

    return { bundle, kid };
  }

private async validateThreatDelta(signed: string): Promise<ThreatDeltaPayload> {
  const { payloadText } = await this.verifyEd25519JwsPayload(
    signed,
    "agentbouncer-threat-delta+jws",
    4 * 1024 * 1024,
  );
  const parsed = JSON.parse(payloadText) as Record<string, unknown>;
  if (parsed.issuer !== this.options.bundleIssuer) {
    throw new Error("threat_delta_issuer_mismatch");
  }
  const delta = ThreatDeltaPayloadSchema.parse({
    sequence: parsed.sequence,
    generatedAt: parsed.generatedAt,
    revokedKeyLocators: parsed.revokedKeyLocators,
    sanctionedPrincipals: parsed.sanctionedPrincipals,
    revokedMandateIds: parsed.revokedMandateIds,
  });

  if (delta.generatedAt) {
    const genMs = Date.parse(delta.generatedAt);
    if (genMs > Date.now() + 30_000) {
      throw new Error("threat_delta_generated_in_future");
    }
    if (Date.now() - genMs > this.options.maxOfflineMs) {
      throw new Error("threat_delta_stale_expired");
    }
  }

  const incomingSeq = BigInt(delta.sequence);
  if (incomingSeq < this.threatSequence) {
    throw new Error("threat_delta_rollback_detected");
  }

  return delta;
}

  private assertUsable(bundle: PolicyBundle) {
    const limit = Math.min(
      Date.parse(bundle.offlineUntil),
      Date.parse(bundle.generatedAt) + this.options.maxOfflineMs,
    );

    if (Date.now() >= limit) {
      throw new Error("bundle_offline_limit_exceeded");
    }
  }

  private install(bundle: PolicyBundle, signed: string, kid: string, etag: string | null) {
    this.bundle = bundle;
    this.signedBundle = signed;
    this.bundleKeyId = kid;
    this.bundleSha256 = createHash("sha256").update(signed, "utf8").digest("hex");
    this.etag = etag;

    const compiled = getCompiledBundleIndex(bundle);
    if (bundle.threatDelta) {
      const bSeq = BigInt(bundle.threatDelta.sequence);
      if (bSeq >= this.threatSequence) {
        this.threatSequence = bSeq;
        this.latestThreatDelta = bundle.threatDelta;
      } else if (this.latestThreatDelta) {
        compiled.applyThreatDelta(this.latestThreatDelta);
      }
    } else if (this.latestThreatDelta) {
      compiled.applyThreatDelta(this.latestThreatDelta);
    }
  }

  async start() {
    if (this.closed) {
      throw new Error("bundle_manager_closed");
    }

    if (this.started) {
      return;
    }

    const cached = await this.options.snapshotStore.load();

    if (cached !== null) {
      try {
        const { bundle, kid } = await this.validate(cached);
        this.install(bundle, cached, kid, null);
      } catch (error) {
        this.report(error);
      }
    }

    if (this.options.bootstrapSignedBundle) {
      const signed = this.options.bootstrapSignedBundle;
      const { bundle, kid } = await this.validate(signed, { checkRollback: false });

      const shouldInstallBootstrap =
        !this.bundle || BigInt(bundle.bundleSequence) > BigInt(this.bundle.bundleSequence);

      if (shouldInstallBootstrap) {
        try {
          this.assertUsable(bundle);
          await this.options.snapshotStore.save(signed);
          this.install(bundle, signed, kid, null);
        } catch (error) {
          this.report(error);
        }
      }
    }

    let usable = false;

    if (this.bundle) {
      try {
        this.assertUsable(this.bundle);
        usable = true;
      } catch {
        usable = false;
      }
    }

    if (!usable) {
      await this.refresh();
    } else if (this.options.syncMode === "background") {
      void this.refresh().catch((error) => {
        this.report(error);
      });
    }

    this.getSnapshot();
    this.started = true;

    if (this.options.syncMode === "request") {
      return;
    }

    this.timer = setInterval(
      () => {
        void this.refresh().catch((error) => {
          this.report(error);
        });
      },
      this.options.syncIntervalMs * (0.9 + Math.random() * 0.2),
    );
    this.timer.unref?.();

    const deltaInterval = this.options.threatDeltaIntervalMs ?? 15_000;
    if (this.options.threatDeltaUrl && deltaInterval >= 1_000) {
      this.threatTimer = setInterval(
        () => {
          void this.refreshThreatDelta().catch((error) => {
            this.report(error);
          });
        },
        deltaInterval * (0.9 + Math.random() * 0.2),
      );
      this.threatTimer.unref?.();
    }
  }

  refresh(): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error("bundle_manager_closed"));
    }

    if (this.refreshPromise) {
      return this.refreshPromise;
    }

    this.refreshPromise = this.performRefresh()
      .then(
        () => {
          const interval = this.options.syncIntervalMs * (0.9 + Math.random() * 0.2);
          this.nextRefreshAt = Date.now() + interval;
        },
        (error: unknown) => {
          this.nextRefreshAt = Date.now() + Math.min(this.options.syncIntervalMs, 5_000);
          throw error;
        },
      )
      .finally(() => {
        this.refreshPromise = null;
      });

    return this.refreshPromise;
  }

  refreshThreatDelta(): Promise<void> {
    if (this.closed) {
      return Promise.reject(new Error("bundle_manager_closed"));
    }
    if (!this.options.threatDeltaUrl) {
      return Promise.resolve();
    }
    if (this.threatRefreshPromise) {
      return this.threatRefreshPromise;
    }

    this.threatRefreshPromise = this.performThreatDeltaRefresh().finally(() => {
      this.threatRefreshPromise = null;
    });

    return this.threatRefreshPromise;
  }

  private async performThreatDeltaRefresh() {
    if (!this.options.threatDeltaUrl) return;

    const headers: Record<string, string> = {
      accept: "application/json",
      authorization: `Bearer ${this.options.apiKey}`,
    };

    if (this.threatEtag) {
      headers["if-none-match"] = this.threatEtag;
    }

    const response = await this.options.fetch(this.options.threatDeltaUrl, {
      method: "GET",
      headers,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([this.abort.signal, AbortSignal.timeout(5000)]),
    });

    if (response.status === 304 || response.status === 404) {
      return;
    }

    if (!response.ok) {
      throw new Error(`threat_delta_download_failed:${response.status}`);
    }

    const body = await readLimitedJson(response, 4 * 1024 * 1024);
    if (
      !body ||
      typeof body !== "object" ||
      Array.isArray(body) ||
      !("signedDelta" in body) ||
      typeof body.signedDelta !== "string"
    ) {
      throw new Error("invalid_threat_delta_response");
    }

    const delta = await this.validateThreatDelta(body.signedDelta);
    if (this.closed) return;

    this.threatSequence = BigInt(delta.sequence);
    this.latestThreatDelta = delta;
    this.threatEtag = response.headers.get("etag");

    if (this.bundle) {
      getCompiledBundleIndex(this.bundle).applyThreatDelta(delta);
    }
  }

  async refreshForRequest(): Promise<void> {
    if (this.options.syncMode !== "request") {
      return;
    }

    if (this.refreshPromise) {
      await this.refreshPromise.catch(() => {});
      return;
    }

    if (Date.now() < this.nextRefreshAt) {
      return;
    }

    try {
      await this.refresh();
    } catch (error) {
      this.report(error);
    }
  }

  private async performRefresh() {
    const headers: Record<string, string> = {
      accept: "application/json",
      authorization: `Bearer ${this.options.apiKey}`,
    };

    if (this.etag) {
      headers["if-none-match"] = this.etag;
    }

    const response = await this.options.fetch(this.options.bundleUrl, {
      method: "GET",
      headers,
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([this.abort.signal, AbortSignal.timeout(5000)]),
    });

    if (response.status === 304) {
      this.getSnapshot();
      return;
    }

    if (!response.ok) {
      throw new Error(`bundle_download_failed:${response.status}`);
    }

    const body = await readLimitedJson(response, 32 * 1024 * 1024);

    if (
      !body ||
      typeof body !== "object" ||
      Array.isArray(body) ||
      !("signedBundle" in body) ||
      typeof body.signedBundle !== "string"
    ) {
      throw new Error("invalid_bundle_response");
    }

    const signed = body.signedBundle;
    const { bundle, kid } = await this.validate(signed);

    this.assertUsable(bundle);

    if (this.closed) {
      return;
    }

    await this.options.snapshotStore.save(signed);

    if (this.closed) {
      return;
    }

    this.install(bundle, signed, kid, response.headers.get("etag"));
  }

  getSnapshot() {
    if (this.closed || !this.bundle || !this.signedBundle || !this.bundleSha256 || !this.bundleKeyId) {
      throw new Error("policy_bundle_not_loaded");
    }

    this.assertUsable(this.bundle);

    return {
      bundle: this.bundle,
      signedBundle: this.signedBundle,
      bundleSha256: this.bundleSha256,
      bundleKeyId: this.bundleKeyId,
      threatSequence: this.threatSequence.toString(),
      fresh: Date.now() < Date.parse(this.bundle.refreshAfter),
    };
  }

  async close() {
    this.closed = true;

    this.abort.abort();

    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }

    if (this.threatTimer) {
      clearInterval(this.threatTimer);
      this.threatTimer = null;
    }

    await Promise.all([
      this.refreshPromise?.catch(() => {}),
      this.threatRefreshPromise?.catch(() => {}),
    ]);
  }
}