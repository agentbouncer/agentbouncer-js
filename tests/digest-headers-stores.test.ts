//tests/digest-headers-stores.test.ts
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  createContentDigest,
  verifyContentDigest,
  verifyRequestContentDigest,
} from "../src/digest.js";
import { collectVerificationHeaders } from "../src/headers.js";
import { MemoryPolicySnapshotStore } from "../src/memory-snapshot-store.js";
import { MemoryRateLimitStore, extractClientIp } from "../src/rate-limit.js";
import { MemoryReplayStore } from "../src/replay-store.js";
import { FilePolicySnapshotStore } from "../src/snapshot-store.js";

describe("content-digest utilities", () => {
  it("computes and verifies RFC 9530 sha-256 Content-Digest without consuming original Request body", async () => {
    const payload = JSON.stringify({ hello: "agentbouncer" });
    const digestHeader = createContentDigest(payload);

    expect(verifyContentDigest(payload, digestHeader)).toBe(true);
    expect(verifyContentDigest("tampered", digestHeader)).toBe(false);

    const request = new Request("https://api.example.com/v1/echo", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-digest": digestHeader,
      },
      body: payload,
    });

    const checked = await verifyRequestContentDigest(request);
    expect(checked).toEqual({
      present: true,
      valid: true,
      contentDigest: digestHeader,
    });

    // Downstream application handler must still be able to read request.json()
    expect(await request.json()).toEqual({ hello: "agentbouncer" });
  });

  it("rejects multi-member dictionary smuggling and oversized bodies in verifyRequestContentDigest", async () => {
    const payload = "hello";
    const validSingle = createContentDigest(payload);

    const smuggledRequest = new Request("https://api.example.com/v1/echo", {
      method: "POST",
      headers: {
        "content-digest": `${validSingle}, sha-512=:AAAA:`,
      },
      body: payload,
    });

    const smuggledResult = await verifyRequestContentDigest(smuggledRequest);
    expect(smuggledResult.present).toBe(true);
    expect(smuggledResult.valid).toBe(false);

    const largeBody = "x".repeat(2048);
    const largeRequest = new Request("https://api.example.com/v1/echo", {
      method: "POST",
      headers: { "content-digest": createContentDigest(largeBody) },
      body: largeBody,
    });

    await expect(verifyRequestContentDigest(largeRequest, 512)).rejects.toThrow("request_body_too_large");
  });
});

describe("sensitive header filtering", () => {
  it("strips authorization, cookies, and API keys while preserving signature headers", () => {
    const headers = new Headers({
      Authorization: "Bearer secret-user-token",
      Cookie: "sid=secret",
      "X-Api-Key": "secret-key",
      "Signature-Agent": '"https://agent.example.com"',
      "Content-Type": "application/json",
    });

    const collected = collectVerificationHeaders(headers, {
      "Proxy-Authorization": "Basic secret",
      "X-Custom": "allowed",
    });

    expect(collected).toEqual({
      "signature-agent": '"https://agent.example.com"',
      "content-type": "application/json",
      "x-custom": "allowed",
    });
  });
});

describe("replay, rate-limit, IP extraction, and snapshot stores", () => {
  it("prevents replay within validity window and allows expired entries to be cleaned up", async () => {
    const store = new MemoryReplayStore(2);
    const future = new Date(Date.now() + 30_000);
    const past = new Date(Date.now() - 1_000);

    expect(await store.consume("sig-expired", past)).toBe(false);
    expect(await store.consume("sig-1", future)).toBe(true);
    expect(await store.consume("sig-1", future)).toBe(false);
    expect(await store.consume("sig-2", future)).toBe(true);
    // Max capacity (2) reached with active non-expired digests -> fails closed
    expect(await store.consume("sig-3", future)).toBe(false);
  });

  it("enforces sliding bucket rate limits and evicts oldest keys when full", async () => {
    const store = new MemoryRateLimitStore(2);

    const d1 = await store.consume("ip:1", 2, 10_000);
    expect(d1.allowed).toBe(true);
    expect(d1.remaining).toBe(1);

    const d2 = await store.consume("ip:1", 2, 10_000);
    expect(d2.allowed).toBe(true);
    expect(d2.remaining).toBe(0);

    const d3 = await store.consume("ip:1", 2, 10_000);
    expect(d3.allowed).toBe(false);
    expect(d3.retryAfterSeconds).toBeGreaterThanOrEqual(1);

    await store.consume("ip:2", 2, 10_000);
    const evictedOk = await store.consume("ip:3", 2, 10_000);
    expect(evictedOk.allowed).toBe(true);
  });

  it("extracts client IP safely without trusting spoofable proxy headers unless explicitly enabled", () => {
    const headers = new Headers({
      "x-forwarded-for": "1.2.3.4, [::ffff:203.0.113.19]:443",
      "x-real-ip": "198.51.100.7:8080",
      "cf-connecting-ip": "[2001:db8::1]:8443",
    });

    expect(extractClientIp(headers)).toBeNull();
    expect(extractClientIp(headers, undefined, true)).toBe("203.0.113.19");
    expect(extractClientIp(new Headers({ "x-real-ip": "198.51.100.7:8080" }), undefined, true)).toBe(
      "198.51.100.7",
    );
    expect(extractClientIp(headers, "cf-connecting-ip", false)).toBe("2001:db8::1");
  });

  it("persists and reloads snapshots atomically in MemoryPolicySnapshotStore and FilePolicySnapshotStore", async () => {
    const mem = new MemoryPolicySnapshotStore();
    expect(await mem.load()).toBeNull();
    await mem.save("jws-token");
    expect(await mem.load()).toBe("jws-token");

    const dir = await mkdtemp(join(tmpdir(), "ab-sdk-test-"));
    try {
      const filePath = join(dir, "nested", "policy.jws");
      const fileStore = new FilePolicySnapshotStore(filePath);

      expect(await fileStore.load()).toBeNull();
      await fileStore.save("signed.bundle.payload");
      expect(await fileStore.load()).toBe("signed.bundle.payload");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});