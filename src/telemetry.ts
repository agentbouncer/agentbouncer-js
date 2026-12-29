//SDK/src/telemetry.ts
import { createHash, randomUUID } from "node:crypto";

import type { AgentBouncerVerificationResult } from "./types.js";

type Aggregate = {
  fingerprint: string;
  startedAt: string;
  endedAt: string;
  count: number;
  verified: boolean;
  allowed: boolean;
  reason: string | null;
  signerType: string | null;
  providerId: string | null;
  providerSlug: string | null;
  projectKeyId: string | null;
  action: string | null;
  tool: string | null;
  policyMode: string | null;
  riskLevel: string | null;
  sample?: Record<string, unknown>;
};

export type TelemetryBufferOptions = {
  apiKey: string;
  telemetryUrl: string;
  flushIntervalMs: number;
  maxEntries: number;
  fetch: typeof globalThis.fetch;
  sdkVersion: string;
};

function truncate(value: unknown, maxLength: number) {
  return typeof value === "string" ? value.slice(0, maxLength) : null;
}

function hashFingerprint(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

export class TelemetryBuffer {
  private aggregates = new Map<string, Aggregate>();
  private readonly instanceId = randomUUID();
  private timer: ReturnType<typeof setInterval> | null = null;
  private flushPromise: Promise<void> | null = null;
  private pending: {
    body: string;
    itemCount: number;
    eventCount: number;
  } | null = null;
  private closed = false;
  private readonly maxEntries: number;
  droppedEvents = 0;

  constructor(private readonly options: TelemetryBufferOptions) {
    if (
      !Number.isInteger(options.maxEntries) ||
      options.maxEntries < 1 ||
      !Number.isFinite(options.flushIntervalMs) ||
      options.flushIntervalMs < 1
    ) {
      throw new Error("invalid_telemetry_options");
    }

    this.maxEntries = Math.min(options.maxEntries, 500);
  }

  start() {
    if (this.timer) {
      return;
    }

    this.closed = false;

    this.timer = setInterval(() => {
      void this.flush().catch((error) => {
        console.error("AgentBouncer telemetry flush failed", error);
      });
    }, this.options.flushIntervalMs);

    this.timer.unref?.();
  }

  record(result: AgentBouncerVerificationResult) {
    if (this.closed) {
      return;
    }

    const dimensions = {
      verified: result.verified,
      allowed: result.allowed,
      reason: truncate(result.reason ?? result.policy?.wouldBlockReason, 80),
      signerType: truncate(result.agent?.type, 40),
      providerId: truncate(result.provider?.id, 191),
      providerSlug: truncate(result.provider?.slug, 120),
      projectKeyId: truncate(result.agent?.projectKey?.id, 191),
      action: truncate(result.request?.action, 120),
      tool: truncate(result.request?.tool, 120),
      policyMode: truncate(result.policy?.mode, 40),
      riskLevel: truncate(result.risk?.level, 24),
    };

    const now = new Date();
    const timestamp = now.toISOString();

    const bucket = new Date(now);
    bucket.setUTCMinutes(0, 0, 0);

    const fingerprint = hashFingerprint({
      bucketStart: bucket.toISOString(),
      ...dimensions,
    });

    const existing = this.aggregates.get(fingerprint);

    if (existing) {
      if (existing.count >= 1_000_000) {
        this.droppedEvents += 1;
        return;
      }

      existing.count += 1;

      if (timestamp < existing.startedAt) {
        existing.startedAt = timestamp;
      }

      if (timestamp > existing.endedAt) {
        existing.endedAt = timestamp;
      }

      return;
    }

    if (this.aggregates.size >= this.maxEntries) {
      this.droppedEvents += 1;
      return;
    }

    const hasPassports = Array.isArray(result.passports) && result.passports.length > 0;
    const includeSample = !result.allowed || !result.verified || hasPassports;

    this.aggregates.set(fingerprint, {
      fingerprint,
      startedAt: timestamp,
      endedAt: timestamp,
      count: 1,
      ...dimensions,
      ...(includeSample
        ? {
            sample: {
              checks: result.checks,
              detail: truncate(result.detail, 500),
              expectedTag: result.expectedTag ?? null,
              tag: result.tag ?? null,
              ...(result.unverifiedSignature
                ? {
                    unverifiedSignature: {
                      signatureAgent: truncate(result.unverifiedSignature.signatureAgent, 300),
                      keyid: truncate(result.unverifiedSignature.keyid, 191),
                      tag: truncate(result.unverifiedSignature.tag, 80),
                      reason: truncate(result.unverifiedSignature.reason, 80),
                    },
                  }
                : {}),
              ...(hasPassports
                ? {
                    passports: result.passports!.slice(0, 10).map((p) => ({
                      scheme: p.scheme,
                      status: p.status,
                      source: p.source,
                      issuer: truncate(p.issuer, 160),
                      subject: truncate(p.subject, 160),
                    })),
                  }
                : {}),
            },
          }
        : {}),
    });
  }

  async flushBuffered(): Promise<void> {
    // A retry or in-flight send owns the first flush. Include events already
    // waiting behind it, without looping as new requests keep arriving.
    const needsSecondBatch = (this.pending !== null || this.flushPromise !== null) && this.aggregates.size > 0;
    await this.flush();
    if (needsSecondBatch) {
      await this.flush();
    }
  }

  flush(): Promise<void> {
    if (this.flushPromise) {
      return this.flushPromise;
    }

    this.flushPromise = this.performFlush().finally(() => {
      this.flushPromise = null;
    });

    return this.flushPromise;
  }

  private async performFlush() {
    if (!this.pending) {
      if (this.aggregates.size === 0) {
        return;
      }

      const items = Array.from(this.aggregates.values());
      const batchId = randomUUID();

      this.pending = {
        body: JSON.stringify({
          batchId,
          sdkInstanceId: this.instanceId,
          sdkVersion: this.options.sdkVersion,
          items,
        }),
        itemCount: items.length,
        eventCount: items.reduce((sum, item) => sum + item.count, 0),
      };

      this.aggregates = new Map();
    }

    const pending = this.pending;

    const response = await this.options.fetch(this.options.telemetryUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${this.options.apiKey}`,
        "user-agent": `@agentbouncer/sdk/${this.options.sdkVersion}`,
      },
      body: pending.body,
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });

    const ack = (await response.json().catch(() => null)) as {
      ok?: boolean;
      duplicate?: boolean;
      acceptedItems?: number;
      acceptedEvents?: number;
    } | null;

    if (
      !response.ok ||
      ack?.ok !== true ||
      (ack.duplicate !== true &&
        (ack.acceptedItems !== pending.itemCount || ack.acceptedEvents !== pending.eventCount))
    ) {
      if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) {
        this.droppedEvents += pending.eventCount;
        this.pending = null;
        throw new Error(`Telemetry batch rejected permanently: HTTP ${response.status}`);
      }

      throw new Error(`Telemetry delivery failed: HTTP ${response.status}`);
    }

    this.pending = null;
  }

  async close() {
    this.closed = true;

    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }

    if (this.flushPromise) {
      await this.flushPromise.catch(() => {});
    }

    for (let attempt = 0; attempt < 2 && (this.pending || this.aggregates.size > 0); attempt += 1) {
      try {
        await this.flush();
      } catch {
        break;
      }
    }
  }
}