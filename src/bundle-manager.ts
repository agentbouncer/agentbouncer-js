//SDK/src/bundle-manager.ts
import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import { createHash } from "node:crypto";
import { BundleSchema, PublicJwkSchema } from "./contracts.js";
import type { PolicyBundle } from "./contracts.js";
import type { PolicySnapshotStore } from "./snapshot-store.js";
import { readLimitedJson } from "./read-limited-json.js";

export type PolicyBundleManagerOptions = {
  apiKey: string;
  projectId: string;
  bundleIssuer: string;
  bundleUrl: string;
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
  private timer: ReturnType<typeof setInterval> | null = null;
  private refreshPromise: Promise<void> | null = null;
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

  private async validate(
    signed: string,
    options?: { checkRollback?: boolean },
  ): Promise<{ bundle: PolicyBundle; kid: string }> {
    const checkRollback = options?.checkRollback ?? true;

    if (Buffer.byteLength(signed, "utf8") > 32 * 1024 * 1024) {
      throw new Error("snapshot_too_large");
    }

    const header = decodeProtectedHeader(signed);

    if (
      header.alg !== "EdDSA" ||
      header.typ !== "agentbouncer-policy-bundle+jws" ||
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

    const bundle = BundleSchema.parse(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(verified.payload)),
    );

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

    return { bundle, kid: header.kid };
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

    await this.refreshPromise?.catch(() => {});
  }
}