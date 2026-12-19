//tests/security-edge-cases.test.ts
import { signerFromJWK } from "web-bot-auth/crypto";
import { describe, expect, it, vi } from "vitest";
import { createContentDigest } from "../src/digest.js";
import { verifyHttpSignature } from "../src/http-signature.js";
import {
  createAgentBouncer,
  createAgentBouncerSigner,
  createMtlsHeaderVerifier,
  createPaymentPassportVerifier,
  verifyMcpRequest,
} from "../src/index.js";
import { verifyLocalOAuthToken } from "../src/local-oauth.js";
import { verifyLocally } from "../src/local-verifier.js";
import { MemoryReplayStore } from "../src/replay-store.js";
import { TelemetryBuffer } from "../src/telemetry.js";
import {
  buildTestBundle,
  createEd25519KeyPair,
  createEs256KeyPair,
  mintJwt,
  signTestBundle,
} from "./helpers/fixtures.js";

describe("HTTP signature negative & adversarial branches", () => {
  const projectKey = createEd25519KeyPair("pk-edge");
  const futureProviderKey = createEd25519KeyPair("prov-future");
  const bundle = buildTestBundle({
    projectKeys: [
      {
        id: "pk_edge",
        name: "Edge Key",
        kid: projectKey.kid,
        signatureAgent: "https://edge.merchant.test",
        publicJwk: projectKey.publicJwk,
        scopes: [],
        expiresAt: null,
      },
    ],
    providers: [
      {
        id: "prov_future",
        slug: "future-bot",
        name: "Future Bot",
        kind: "AI_AGENT",
        tier: "TIER_2",
        status: "VERIFIED",
        isTrusted: true,
        trustScore: 80,
        abuseScore: 0,
        identityConfidence: 80,
        securityPosture: 80,
        signatureAgent: "https://future.bot.test",
        keys: [
          {
            kid: futureProviderKey.kid,
            jwk: futureProviderKey.publicJwk,
            alg: "EdDSA",
            notBefore: new Date(Date.now() + 3_600_000).toISOString(),
            expiresAt: null,
          },
        ],
        passports: [],
      },
    ],
  });

  it("rejects incomplete, malformed, missing-agent, future, expired, and oversized-window signatures", async () => {
    const replayStore = new MemoryReplayStore();
    const url = "https://api.merchant.test/v1/ping";
    const now = Math.floor(Date.now() / 1000);

    const incomplete = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: { url, headers: { signature: "sig1=:AAAA:" } },
    });
    expect(incomplete.status === "invalid" && incomplete.reason).toBe("incomplete_signature");

    const malformed = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: { url, headers: { signature: "sig1=:AAAA:", "signature-input": "invalid;;;" } },
    });
    expect(malformed.status === "invalid" && malformed.reason).toBe("malformed_signature_input");

    const noAgent = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url,
        headers: {
          signature: "sig1=:AAAA:",
          "signature-input": `sig1=("@authority");created=${now};expires=${now + 60};keyid="k1";tag="web-bot-auth"`,
        },
      },
    });
    expect(noAgent.status === "invalid" && noAgent.reason).toBe("signature_agent_required");

    const futureCreated = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url,
        headers: {
          "signature-agent": '"https://edge.merchant.test"',
          signature: "sig1=:AAAA:",
          "signature-input": `sig1=("@authority" "signature-agent");created=${now + 120};expires=${now + 180};keyid="${projectKey.kid}";tag="web-bot-auth"`,
        },
      },
    });
    expect(futureCreated.status === "invalid" && futureCreated.reason).toBe("not_yet_valid");

    const expiredSig = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url,
        headers: {
          "signature-agent": '"https://edge.merchant.test"',
          signature: "sig1=:AAAA:",
          "signature-input": `sig1=("@authority" "signature-agent");created=${now - 200};expires=${now - 100};keyid="${projectKey.kid}";tag="web-bot-auth"`,
        },
      },
    });
    expect(expiredSig.status === "invalid" && expiredSig.reason).toBe("expired");

    const longWindow = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url,
        headers: {
          "signature-agent": '"https://edge.merchant.test"',
          signature: "sig1=:AAAA:",
          "signature-input": `sig1=("@authority" "signature-agent");created=${now};expires=${now + 305};keyid="${projectKey.kid}";tag="web-bot-auth"`,
        },
      },
    });
    expect(longWindow.status === "invalid" && longWindow.reason).toBe("window_too_long");

    const notYetValidKey = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url,
        headers: {
          "signature-agent": '"https://future.bot.test"',
          signature: "sig1=:AAAA:",
          "signature-input": `sig1=("@authority" "signature-agent");created=${now};expires=${now + 60};keyid="${futureProviderKey.kid}";tag="web-bot-auth"`,
        },
      },
    });
    expect(notYetValidKey.status === "invalid" && notYetValidKey.reason).toBe("key_not_yet_valid");
  });

  it("rejects weak component coverage on Project Keys and detects expectedTag mismatches", async () => {
    const now = Math.floor(Date.now() / 1000);
    const sigAgent = '"https://edge.merchant.test"';
    const sigParams = `("@authority" "signature-agent");created=${now};expires=${now + 60};keyid="${projectKey.kid}";tag="web-bot-auth"`;
    const base = [
      `"@authority": api.merchant.test`,
      `"signature-agent": ${sigAgent}`,
      `"@signature-params": ${sigParams}`,
    ].join("\n");

    const rawSigner = await signerFromJWK(projectKey.privateJwk as JsonWebKey);
    const sigBytes = await rawSigner.sign(new TextEncoder().encode(base));

    const weakRes = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: "https://api.merchant.test/v1/orders",
        method: "GET",
        headers: {
          "signature-agent": sigAgent,
          "signature-input": `sig1=${sigParams}`,
          signature: `sig1=:${Buffer.from(sigBytes).toString("base64")}:`,
        },
      },
    });
    expect(weakRes.status === "invalid" && weakRes.reason).toBe("weak_signature_profile");

    // Binary Uint8Array signing + expectedTag mismatch check
    const fullSigner = createAgentBouncerSigner({
      privateJwk: projectKey.privateJwk,
      signatureAgent: "https://edge.merchant.test",
    });
    const binaryBody = new Uint8Array([1, 2, 3, 4]);
    const signedBin = await fullSigner.sign({
      url: "https://api.merchant.test/v1/upload",
      method: "POST",
      body: binaryBody,
    });

    const tagMismatch = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: signedBin.url,
        method: signedBin.method,
        headers: signedBin.headers,
        bodyPresent: true,
        bodyDigest: createContentDigest(binaryBody),
        expectedTag: "different-tag",
      },
    });
    expect(tagMismatch.status === "invalid" && tagMismatch.reason).toBe("tag_mismatch");
  });
});

describe("OAuth, Passports, Verifiers & Telemetry edge cases", () => {
  it("handles malformed/oversized/unknown/stale-JWKS OAuth tokens and autonomous_app workloads", async () => {
    const oauthKey = createEs256KeyPair("oauth-edge");
    const staleKey = createEs256KeyPair("oauth-stale");
    const bundle = buildTestBundle({
      oauthIssuers: [
        {
          issuer: "https://auth.live.test",
          audience: "https://api.live.test",
          algorithms: ["ES256"],
          tokenType: "*",
          requiredScopes: ["api:access"],
          jwks: { keys: [oauthKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
        {
          issuer: "https://auth.stale.test",
          audience: "https://api.live.test",
          algorithms: ["ES256"],
          tokenType: "at+jwt",
          requiredScopes: [],
          jwks: { keys: [staleKey.publicJwk] },
          keysValidUntil: new Date(Date.now() - 10_000).toISOString(),
        },
      ],
    });

    expect((await verifyLocalOAuthToken(bundle, "x".repeat(33_000))).status).toBe("malformed");
    expect((await verifyLocalOAuthToken(bundle, "not.a.jwt")).status).toBe("malformed");

    const unknownIss = await mintJwt({
      key: oauthKey,
      claims: { iss: "https://unknown.test", aud: "https://api.live.test", sub: "u1" },
    });
    expect((await verifyLocalOAuthToken(bundle, unknownIss)).status).toBe("unknown_issuer");

    const staleIss = await mintJwt({
      key: staleKey,
      claims: { iss: "https://auth.stale.test", aud: "https://api.live.test", sub: "u1" },
    });
    expect((await verifyLocalOAuthToken(bundle, staleIss)).status).toBe("unavailable");

    const missingReqScope = await mintJwt({
      key: oauthKey,
      claims: { iss: "https://auth.live.test", aud: "https://api.live.test", sub: "u1", scope: "other" },
    });
    expect((await verifyLocalOAuthToken(bundle, missingReqScope)).status).toBe("invalid");

    const autonomousJwt = await mintJwt({
      key: oauthKey,
      claims: {
        iss: "https://auth.live.test",
        aud: "https://api.live.test",
        sub: "service-client-1",
        client_id: "service-client-1",
        scope: "api:access",
      },
    });
    const autoRes = await verifyLocalOAuthToken(bundle, autonomousJwt);
    expect(autoRes.status).toBe("valid");
    expect(autoRes.workloadType).toBe("autonomous_app");
  });

  it("covers bundle passports, A2A card hints, failed mTLS, unconfigured Skyfire/x402, and invalid AgentKit domain", async () => {
    const provKey = createEd25519KeyPair("prov-pp");
    const oauthKey = createEs256KeyPair("oauth-auto");
    const bundle = buildTestBundle({
      oauthIssuers: [
        {
          issuer: "https://auth.live.test",
          audience: "https://api.merchant.test",
          algorithms: ["ES256"],
          tokenType: "*",
          requiredScopes: [],
          jwks: { keys: [oauthKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      providers: [
        {
          id: "prov_pp",
          slug: "verified-org-bot",
          name: "Verified Org Bot",
          kind: "AI_AGENT",
          tier: "TIER_2",
          status: "VERIFIED",
          isTrusted: true,
          trustScore: 85,
          abuseScore: 0,
          identityConfidence: 85,
          securityPosture: 85,
          signatureAgent: "https://orgbot.test",
          keys: [{ kid: provKey.kid, jwk: provKey.publicJwk, alg: "EdDSA", notBefore: null, expiresAt: null }],
          passports: [
            {
              scheme: "org_verified",
              assertionType: "DOMAIN_ATTESTED",
              issuer: "https://control.agentbouncer.test",
              status: "ACTIVE",
              subject: "orgbot.test",
              score: 90,
              expiresAt: null,
            },
          ],
        },
      ],
    });

    const signer = createAgentBouncerSigner({
      privateJwk: provKey.privateJwk,
      signatureAgent: "https://orgbot.test",
    });
    const signedReq = await signer.sign({
      url: "https://api.merchant.test/v1/info",
      headers: {
        "a2a-agent-card": "https://orgbot.test/.well-known/agent.json",
        "x-payment": "raw-x402-header",
        "skyfire-pay-id": await mintJwt({
          key: oauthKey,
          claims: { iss: "https://skyfire.test", sub: "sky-1" },
        }),
      },
    });

    const autonomousToken = await mintJwt({
      key: oauthKey,
      claims: {
        iss: "https://auth.live.test",
        aud: "https://api.merchant.test",
        sub: "app_1",
        idtyp: "app",
      },
    });

    const okResult = await verifyLocally({
      bundle,
      snapshotFresh: true,
      replayStore: new MemoryReplayStore(),
      passportVerifiers: [createPaymentPassportVerifier()],
      payload: {
        url: signedReq.url,
        method: "GET",
        headers: signedReq.headers,
        userToken: autonomousToken,
      },
    });

    expect(okResult.passports?.map((p) => `${p.scheme}:${p.status}`)).toEqual(
      expect.arrayContaining([
        "org_verified:verified",
        "enterprise_oidc:verified",
        "a2a_card_hint:presented",
        "skyfire_kya:presented",
        "x402:presented",
      ]),
    );

    // Invalid runtime AgentKit domain + failed mTLS proxy check
    const badAgentKit = Buffer.from(
      JSON.stringify({ address: "0xabc", domain: "wrong-host.test" }),
    ).toString("base64url");

    const failedRuntime = await verifyLocally({
      bundle,
      snapshotFresh: true,
      replayStore: new MemoryReplayStore(),
      passportVerifiers: [createMtlsHeaderVerifier({ trustedProxyConfirmed: true })],
      payload: {
        url: "https://api.merchant.test/v1/info",
        method: "GET",
        headers: {
          agentkit: badAgentKit,
          "x-client-cert-verified": "FAILED",
        },
      },
    });

    expect(failedRuntime.allowed).toBe(false);
    expect(failedRuntime.reason).toBe("invalid_passport_world_agentkit");
  });

  it("handles TelemetryBuffer permanent 400 drops, duplicate acks, and MCP GET/DELETE/400/413/batch-disabled flows", async () => {
    let call = 0;
    const telemetry = new TelemetryBuffer({
      apiKey: "ab_key",
      telemetryUrl: "https://control.agentbouncer.test/api/v1/telemetry/batch",
      flushIntervalMs: 60_000,
      maxEntries: 2,
      sdkVersion: "1.1.1",
      fetch: vi.fn(async () => {
        call += 1;
        if (call === 1) {
          return new Response(JSON.stringify({ ok: false, error: "invalid_batch" }), { status: 400 });
        }
        return new Response(JSON.stringify({ ok: true, duplicate: true }), { status: 200 });
      }),
    });

    telemetry.start();
    telemetry.record({ verified: true, allowed: true, reason: null });
    await expect(telemetry.flush()).rejects.toThrow(/rejected permanently: HTTP 400/);
    expect(telemetry.droppedEvents).toBe(1);

    telemetry.record({ verified: true, allowed: true, reason: "r1" });
    telemetry.record({ verified: false, allowed: false, reason: "r2" });
    // Exceeds maxEntries=2 -> increments droppedEvents
    telemetry.record({ verified: false, allowed: false, reason: "r3" });
    expect(telemetry.droppedEvents).toBe(2);

    await telemetry.close();

    // MCP edge cases + Client malformed auth & content-digest mismatch
    const bundleKey = createEd25519KeyPair("bnd-mcp-edge");
    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "allow-mcp-lifecycle",
              name: "Allow SSE, session delete, resources, and client responses",
              effect: "ALLOW",
              actions: ["mcp/sse", "mcp/session.delete", "resources/read", "mcp/client_response"],
              tools: ["*"],
              credential: "public",
            },
          ],
        },
      },
    });

    const signedBundle = await signTestBundle(bundle, bundleKey);
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_key",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      telemetry: true,
      telemetryFlushIntervalMs: 60_000,
      fetch: vi.fn(async (input) => {
        if (String(input).endsWith("/api/v1/policy-bundle")) {
          return new Response(null, { status: 304 });
        }
        return new Response(JSON.stringify({ ok: true, duplicate: true }), { status: 200 });
      }),
    });

    try {
      await bouncer.refreshPolicies();

      const badDigest = await bouncer.verify({
        request: new Request("https://mcp.merchant.test/api", {
          method: "POST",
          headers: { "content-digest": createContentDigest("expected") },
          body: "actual-different-body",
        }),
      });
      expect(badDigest.reason).toBe("content_digest_mismatch");

      const badAuth = await bouncer.verify({
        request: new Request("https://mcp.merchant.test/api", {
          headers: { authorization: "Basic dXNlcjpwYXNz" },
        }),
      });
      expect(badAuth.reason).toBe("malformed_authorization");

      const sseGuard = await verifyMcpRequest(bouncer, {
        request: new Request("https://mcp.merchant.test/mcp", { method: "GET" }),
      });
      expect(sseGuard.allowed).toBe(true);
      expect(sseGuard.operations[0]?.action).toBe("mcp/sse");

      const delGuard = await verifyMcpRequest(bouncer, {
        request: new Request("https://mcp.merchant.test/mcp", { method: "DELETE" }),
      });
      expect(delGuard.allowed).toBe(true);
      expect(delGuard.operations[0]?.action).toBe("mcp/session.delete");

      const resReadGuard = await verifyMcpRequest(bouncer, {
        request: new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify([
            { jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "file:///docs.md" } },
            { jsonrpc: "2.0", id: 2, result: { ack: true } },
          ]),
        }),
      });
      expect(resReadGuard.allowed).toBe(true);
      expect(resReadGuard.operations[0]?.tool).toBe("resource:file:///docs.md");
      expect(resReadGuard.operations[1]?.action).toBe("mcp/client_response");

      const batchDisabled = await verifyMcpRequest(bouncer, {
        allowBatch: false,
        request: new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify([{ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "a" } }]),
        }),
      });
      expect(batchDisabled.allowed).toBe(false);
      expect(batchDisabled.response?.status).toBe(400);

      const badJson = await verifyMcpRequest(bouncer, {
        request: new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          body: "{not-valid-json",
        }),
      });
      expect(badJson.allowed).toBe(false);
      expect(badJson.response?.status).toBe(400);

      const tooLarge = await verifyMcpRequest(bouncer, {
        maxBodyBytes: 32,
        request: new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "x".repeat(100) } }),
        }),
      });
      expect(tooLarge.allowed).toBe(false);
      expect(tooLarge.response?.status).toBe(413);
    } finally {
      await bouncer.close();
    }
  });
});