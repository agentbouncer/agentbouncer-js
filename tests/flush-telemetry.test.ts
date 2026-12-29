// tests/flush-telemetry.test.ts
import { describe, expect, it, vi } from "vitest";
import { createAgentBouncer } from "../src/index.js";
import { buildTestBundle, createEd25519KeyPair, signTestBundle } from "./helpers/fixtures.js";

async function setup(telemetry = true) {
  const key = createEd25519KeyPair("bundle-kid");
  const bundle = buildTestBundle();
  const send = vi.fn(async (body: string) => {
    const { items } = JSON.parse(body) as { items: { count: number }[] };
    return Response.json({
      ok: true,
      acceptedItems: items.length,
      acceptedEvents: items.reduce((sum, item) => sum + item.count, 0),
    });
  });
  const client = await createAgentBouncer({
    apiKey: "test-key",
    projectId: bundle.projectId,
    controlPlaneUrl: bundle.issuer,
    trustedBundlePublicKeys: { [key.kid]: key.publicJwk },
    bootstrapSignedBundle: await signTestBundle(bundle, key),
    syncMode: "request",
    telemetry,
    telemetryFlushIntervalMs: 60_000,
    fetch: async (url, init) => {
      if (!String(url).endsWith("/api/v1/telemetry/batch")) throw new Error("Unexpected request");
      return send(String(init?.body));
    },
  });
  const verify = () => client.verify({ request: new Request("https://api.example.test/items") });
  return { client, send, verify };
}

describe("flushTelemetry", () => {
  it("sends buffered events without closing the client or sending empty batches", async () => {
    const { client, send, verify } = await setup();
    try {
      await client.flushTelemetry();
      expect(send).not.toHaveBeenCalled();
      await verify();
      await client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(1);
      await verify();
      await client.flushTelemetry();
      await client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(2);
    } finally {
      await client.close();
    }
    await expect(client.flushTelemetry()).rejects.toThrow("agentbouncer_closed");
  });

  it("does nothing when telemetry is disabled", async () => {
    const { client, send, verify } = await setup(false);
    try {
      await verify();
      await client.flushTelemetry();
      expect(send).not.toHaveBeenCalled();
    } finally {
      await client.close();
    }
  });

  it("retries the same failed batch before sending newer events", async () => {
    const { client, send, verify } = await setup();
    try {
      send.mockResolvedValueOnce(new Response(null, { status: 503 }));
      await verify();
      await expect(client.flushTelemetry()).rejects.toThrow("HTTP 503");
      expect(send).toHaveBeenCalledTimes(1);
      await verify();
      await client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(3);
      expect(send.mock.calls[1]).toEqual(send.mock.calls[0]);
      expect(send.mock.calls[2]).not.toEqual(send.mock.calls[0]);
    } finally {
      await client.close();
    }
  });

  it("reports a permanent rejection without retrying the rejected batch", async () => {
    const { client, send, verify } = await setup();
    try {
      send.mockResolvedValueOnce(new Response(null, { status: 400 }));
      await verify();
      await expect(client.flushTelemetry()).rejects.toThrow("HTTP 400");
      await client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(1);
    } finally {
      await client.close();
    }
  });

  it("shares a timer send and flushes queued events once across concurrent callers", async ({ onTestFinished }) => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    onTestFinished(() => { vi.useRealTimers(); });
    const { client, send, verify } = await setup();
    let release!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => {
      release = resolve;
    });
    send.mockReturnValueOnce(pending);
    try {
      await verify();
      vi.advanceTimersByTime(60_000);
      expect(send).toHaveBeenCalledTimes(1);
      // Add a new event during the follow-up send. It belongs to the next flush.
      send.mockImplementationOnce(async () => {
        await verify();
        return Response.json({ ok: true, acceptedItems: 1, acceptedEvents: 1 });
      });
      await verify();
      const first = client.flushTelemetry();
      const second = client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(1);
      release(Response.json({ ok: true, acceptedItems: 1, acceptedEvents: 1 }));
      await Promise.all([first, second]);
      expect(send).toHaveBeenCalledTimes(2);
      await client.flushTelemetry();
      expect(send).toHaveBeenCalledTimes(3);
    } finally {
      release(Response.json({ ok: true, duplicate: true }));
      await client.close();
    }
  });
});
