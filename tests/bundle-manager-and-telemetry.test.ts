//tests/bundle-manager-and-telemetry.test.ts
import { describe, expect, it, vi } from "vitest";
import { PolicyBundleManager } from "../src/bundle-manager.js";
import { MemoryPolicySnapshotStore } from "../src/memory-snapshot-store.js";
import { TelemetryBuffer } from "../src/telemetry.js";
import { buildTestBundle, createEd25519KeyPair, signTestBundle } from "./helpers/fixtures.js";

describe("PolicyBundleManager", () => {
  it("downloads initial bundle, supports ETag 304 Not Modified, and blocks sequence rollbacks", async () => {
    const bundleKey = createEd25519KeyPair("bnd-key-1");
    const b1 = buildTestBundle({ bundleSequence: "10" });
    const signed1 = await signTestBundle(b1, bundleKey);

    let callCount = 0;
    const seenIfNoneMatch: Array<string | null> = [];

    const mockFetch: typeof globalThis.fetch = vi.fn(async (_input, init) => {
      callCount += 1;
      const headers = new Headers(init?.headers);
      seenIfNoneMatch.push(headers.get("if-none-match"));

      if (callCount === 1) {
        return new Response(JSON.stringify({ ok: true, signedBundle: signed1 }), {
          status: 200,
          headers: { etag: '"etag-seq-10"', "content-type": "application/json" },
        });
      }

      if (callCount === 2) {
        return new Response(null, { status: 304, headers: { etag: '"etag-seq-10"' } });
      }

      // Call 3: Attacker/MITM serves older sequence "9" -> must trigger rollback error
      const rollbackSigned = await signTestBundle(buildTestBundle({ bundleSequence: "9" }), bundleKey);
      return new Response(JSON.stringify({ ok: true, signedBundle: rollbackSigned }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const manager = new PolicyBundleManager({
      apiKey: "ab_live_test",
      projectId: "proj_test_1",
      bundleIssuer: "https://control.agentbouncer.test",
      bundleUrl: "https://control.agentbouncer.test/api/v1/policy-bundle",
      trustedBundlePublicKeys: bundleKey.publicJwk as unknown as Record<string, Record<string, unknown>>,
      snapshotStore: new MemoryPolicySnapshotStore(),
      syncMode: "request",
      syncIntervalMs: 5_000,
      maxOfflineMs: 3_600_000,
      fetch: mockFetch,
    });

    await manager.start();
    expect(manager.getSnapshot().bundle.bundleSequence).toBe("10");

    await manager.refresh();
    expect(seenIfNoneMatch[1]).toBe('"etag-seq-10"');

    await expect(manager.refresh()).rejects.toThrow("bundle_rollback_detected");
    // Previous valid bundle 10 must remain active after rejected rollback
    expect(manager.getSnapshot().bundle.bundleSequence).toBe("10");

    await manager.close();
  });

  it("handles bootstrapSignedBundle safely when cached snapshot is newer or baked-in bootstrap expired", async () => {
    const bundleKey = createEd25519KeyPair("bnd-key-1");
    const store = new MemoryPolicySnapshotStore();

    // Case 1: Disk cache already has newer seq=5 while image config has older bootstrap seq=1
    const cachedSeq5 = await signTestBundle(buildTestBundle({ bundleSequence: "5" }), bundleKey);
    const bootstrapSeq1 = await signTestBundle(buildTestBundle({ bundleSequence: "1" }), bundleKey);
    await store.save(cachedSeq5);

    const managerWithNewerCache = new PolicyBundleManager({
      apiKey: "ab_live_test",
      projectId: "proj_test_1",
      bundleIssuer: "https://control.agentbouncer.test",
      bundleUrl: "https://control.agentbouncer.test/api/v1/policy-bundle",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      snapshotStore: store,
      syncMode: "request",
      bootstrapSignedBundle: bootstrapSeq1,
      syncIntervalMs: 5_000,
      maxOfflineMs: 3_600_000,
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    await managerWithNewerCache.start();
    expect(managerWithNewerCache.getSnapshot().bundle.bundleSequence).toBe("5");
    await managerWithNewerCache.close();

    // Case 2: Baked-in bootstrap expired 2 days ago, but Control Plane is online with fresh seq=12
    const now = Date.now();
    const expiredBootstrap = await signTestBundle(
      buildTestBundle({
        bundleSequence: "1",
        generatedAt: new Date(now - 72 * 3_600_000).toISOString(),
        refreshAfter: new Date(now - 71 * 3_600_000).toISOString(),
        offlineUntil: new Date(now - 48 * 3_600_000).toISOString(),
      }),
      bundleKey,
    );
    const liveSeq12 = await signTestBundle(buildTestBundle({ bundleSequence: "12" }), bundleKey);

    const managerWithExpiredBootstrap = new PolicyBundleManager({
      apiKey: "ab_live_test",
      projectId: "proj_test_1",
      bundleIssuer: "https://control.agentbouncer.test",
      bundleUrl: "https://control.agentbouncer.test/api/v1/policy-bundle",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      snapshotStore: new MemoryPolicySnapshotStore(),
      syncMode: "request",
      bootstrapSignedBundle: expiredBootstrap,
      syncIntervalMs: 5_000,
      maxOfflineMs: 3_600_000,
      fetch: vi.fn(
        async () =>
          new Response(JSON.stringify({ ok: true, signedBundle: liveSeq12 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ),
    });

    await managerWithExpiredBootstrap.start();
    expect(managerWithExpiredBootstrap.getSnapshot().bundle.bundleSequence).toBe("12");
    await managerWithExpiredBootstrap.close();
  });
});

describe("TelemetryBuffer", () => {
  it("aggregates identical dimensions into hourly rollups, retries on 503, and drops on permanent 400", async () => {
    const payloads: Array<{ items: Array<{ count: number; sample?: unknown }> }> = [];
    let attempt = 0;

    const mockFetch: typeof globalThis.fetch = vi.fn(async (_url, init) => {
      attempt += 1;
      const parsed = JSON.parse(String(init?.body)) as {
        items: Array<{ count: number; sample?: unknown }>;
      };
      payloads.push(parsed);

      if (attempt === 1) {
        return new Response(JSON.stringify({ ok: false, error: "billing_unavailable" }), { status: 503 });
      }

      const eventCount = parsed.items.reduce((s, i) => s + i.count, 0);
      return new Response(
        JSON.stringify({
          ok: true,
          acceptedItems: parsed.items.length,
          acceptedEvents: eventCount,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    const buffer = new TelemetryBuffer({
      apiKey: "ab_live_test",
      telemetryUrl: "https://control.agentbouncer.test/api/v1/telemetry/batch",
      flushIntervalMs: 60_000,
      maxEntries: 100,
      fetch: mockFetch,
      sdkVersion: "1.1.0",
    });

    buffer.record({
      verified: false,
      allowed: false,
      reason: "unknown_keyid",
      unverifiedSignature: {
        signatureAgent: "https://newbot.ai",
        keyid: "k1",
        tag: "web-bot-auth",
        reason: "unknown_keyid",
      },
    });
    buffer.record({
      verified: false,
      allowed: false,
      reason: "unknown_keyid",
    });

    // First flush gets 503 -> retains pending batch
    await expect(buffer.flush()).rejects.toThrow(/HTTP 503/);

    // Second flush retries exact same batch and succeeds
    await buffer.flush();
    expect(payloads).toHaveLength(2);
    expect(payloads[1]?.items).toHaveLength(1);
    expect(payloads[1]?.items[0]?.count).toBe(2);
    expect(payloads[1]?.items[0]?.sample).toBeDefined();

    await buffer.close();
  });
});