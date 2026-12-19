//tests/client-and-mcp.test.ts
import { describe, expect, it, vi } from "vitest";
import {
  AgentBouncerDeniedError,
  createAgentBouncer,
  createAgentBouncerSigner,
  withMcpProtection,
} from "../src/index.js";
import {
  buildTestBundle,
  createEd25519KeyPair,
  createEs256KeyPair,
  mintJwt,
  signTestBundle,
} from "./helpers/fixtures.js";

describe("AgentBouncer client E2E (MONITOR_ONLY, DDoS auto-block, publicOrigin, feedback)", () => {
  it("allows policy denials in MONITOR_ONLY mode while still enforcing DDoS IP blocks and rate limits", async () => {
    const bundleKey = createEd25519KeyPair("bundle-kid");
    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "MONITOR_ONLY",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [],
        },
        ddos: {
          enabled: true,
          windowSeconds: 60,
          maxRequestsPerIp: 2,
          verifiedMaxRequestsPerIp: 10,
          autoBlockMinutes: 15,
          blockedIps: ["198.51.100.99"],
        },
      },
    });
    const signedBundle = await signTestBundle(bundle, bundleKey);

    const ddosReports: Array<Record<string, unknown>> = [];
    const mockFetch: typeof globalThis.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/policy-bundle")) {
        return new Response(JSON.stringify({ ok: true, signedBundle }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/ddos/report-block")) {
        ddosReports.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_key",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      fetch: mockFetch,
    });

    try {
      // 1. Policy would block, but MONITOR_ONLY lets it through with telemetry annotation
      const r1 = await bouncer.verify({
        request: new Request("https://api.merchant.test/items"),
        clientIp: "203.0.113.5",
      });
      expect(r1.allowed).toBe(true);
      expect(r1.reason).toBeNull();
      expect(r1.policy?.wouldBlockReason).toBe("no_satisfied_allow_rule");
      expect(r1.checks?.policy).toBe("monitor_only");

      // 2. Static blocked IP in bundle MUST still be blocked even in MONITOR_ONLY
      const blockedStatic = await bouncer.verify({
        request: new Request("https://api.merchant.test/items"),
        clientIp: "198.51.100.99",
      });
      expect(blockedStatic.allowed).toBe(false);
      expect(blockedStatic.reason).toBe("ip_blocked");

      // 3. Exhaust anonymous rate limit (limit=2) for 203.0.113.5 -> 2nd succeeds, 3rd triggers rate_limit_exceeded + local auto-block
      const r2 = await bouncer.verify({
        request: new Request("https://api.merchant.test/items"),
        clientIp: "203.0.113.5",
      });
      expect(r2.allowed).toBe(true);

      const r3 = await bouncer.verify({
        request: new Request("https://api.merchant.test/items"),
        clientIp: "203.0.113.5",
      });
      expect(r3.allowed).toBe(false);
      expect(r3.reason).toBe("rate_limit_exceeded");
      expect(ddosReports).toHaveLength(1);
      expect(ddosReports[0]?.ip).toBe("203.0.113.5");

      // 4. Subsequent request from 203.0.113.5 MUST immediately hit local auto-block (ip_blocked)
      const r4 = await bouncer.verify({
        request: new Request("https://api.merchant.test/items"),
        clientIp: "203.0.113.5",
      });
      expect(r4.allowed).toBe(false);
      expect(r4.reason).toBe("ip_blocked");
      expect(ddosReports).toHaveLength(1);
    } finally {
      await bouncer.close();
    }
  });

  it("verifies signed requests behind reverse proxy (publicOrigin), exposes snapshot audit digest, and reports feedback", async () => {
    const bundleKey = createEd25519KeyPair("bundle-kid");
    const providerKey = createEd25519KeyPair("prov-kid");
    const bundle = buildTestBundle({
      providers: [
        {
          id: "prov_1",
          slug: "anthropic-claude",
          name: "Anthropic Claude",
          kind: "AI_AGENT",
          tier: "TIER_1",
          status: "VERIFIED",
          isTrusted: true,
          trustScore: 92,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 90,
          signatureAgent: "https://claude.ai",
          keys: [
            {
              kid: providerKey.kid,
              jwk: providerKey.publicJwk,
              alg: "EdDSA",
              notBefore: null,
              expiresAt: null,
            },
          ],
          passports: [],
        },
      ],
    });
    const signedBundle = await signTestBundle(bundle, bundleKey);

    const capturedFeedback: Array<Record<string, unknown>> = [];
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_key",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      publicOrigin: "https://public.merchant.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async (input, init) => {
        if (String(input).endsWith("/api/v1/policy-bundle")) {
          return new Response(null, { status: 304 });
        }
        if (String(input).endsWith("/api/v1/feedback")) {
          capturedFeedback.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return new Response(
            JSON.stringify({ ok: true, eventId: null, duplicate: false, appliedDeltaTrust: 0, trustScore: 92 }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response("not found", { status: 404 });
      }),
    });

    try {
      const snap = bouncer.getPolicyBundleSnapshot();
      expect(snap.bundleId).toBe("bnd_001");
      expect(snap.bundleSha256).toMatch(/^[a-f0-9]{64}$/);

      // Agent signs against public HTTPS origin, while internal container receives http://127.0.0.1:8080
      const signer = createAgentBouncerSigner({
        privateJwk: providerKey.privateJwk,
        signatureAgent: "https://claude.ai",
      });
      const externalSigned = await signer.sign({
        url: "https://public.merchant.test/v1/catalog?page=2",
      });
      const internalProxiedReq = new Request("http://127.0.0.1:8080/v1/catalog?page=2", {
        method: "GET",
        headers: externalSigned.headers,
      });

      const verification = await bouncer.require({
        request: internalProxiedReq,
        action: "catalog.read",
      });
      expect(verification.allowed).toBe(true);
      expect(verification.provider?.slug).toBe("anthropic-claude");

      const feedbackRes = await bouncer.reportFeedback({
        verification,
        signal: "positive",
        rating: 5,
      });
      expect(feedbackRes.ok).toBe(true);
      expect(capturedFeedback[0]?.providerId).toBe("prov_1");
      expect(capturedFeedback[0]?.decisionId).toBe(verification.decisionId);

      // Unsigned request must throw AgentBouncerDeniedError via bouncer.require()
      await expect(
        bouncer.require({ request: new Request("http://127.0.0.1:8080/v1/catalog") }),
      ).rejects.toBeInstanceOf(AgentBouncerDeniedError);
    } finally {
      await bouncer.close();
    }
  });
});

describe("MCP Guard (verifyMcpRequest & withMcpProtection)", () => {
  it("handles OAuth step-up 401 WWW-Authenticate, 403 insufficient_scope, Accept-Signature, and JSON-RPC batches", async () => {
    const bundleKey = createEd25519KeyPair("bundle-kid");
    const oauthKey = createEs256KeyPair("oauth-kid");
    const agentKey = createEd25519KeyPair("pk-mcp");

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "public-search",
              name: "Public search tool",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["search_docs"],
              credential: "public",
            },
            {
              id: "oauth-billing",
              name: "Billing tool requires OAuth scope",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["create_invoice"],
              credential: "oauth",
              oauthScopes: ["invoices:write"],
            },
            {
              id: "signed-admin",
              name: "Admin prompt requires agent signature",
              effect: "ALLOW",
              actions: ["prompts/get"],
              tools: ["prompt:system_audit"],
              credential: "signature",
            },
          ],
        },
      },
      oauthIssuers: [
        {
          issuer: "https://auth.merchant.test",
          audience: "https://mcp.merchant.test",
          algorithms: ["ES256"],
          tokenType: "at+jwt",
          requiredScopes: [],
          jwks: { keys: [oauthKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      projectKeys: [
        {
          id: "pk_mcp",
          name: "MCP Runner",
          kid: agentKey.kid,
          signatureAgent: "https://runner.merchant.test",
          publicJwk: agentKey.publicJwk,
          scopes: [],
          expiresAt: null,
        },
      ],
    });

    const signedBundle = await signTestBundle(bundle, bundleKey);
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_key",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    const protectedMcpHandler = withMcpProtection(bouncer, async (req, ctx) => {
      // Verify request body is still readable by the actual MCP server!
      const raw = (await req.json().catch(() => null)) as unknown;
      return Response.json({
        ok: true,
        ops: ctx.operations.map((o) => ({ action: o.action, tool: o.tool })),
        hasBody: raw !== null,
      });
    });

    try {
      // 1. Unsupported HTTP method -> 405
      const putRes = await protectedMcpHandler(
        new Request("https://mcp.merchant.test/mcp", { method: "PUT" }),
      );
      expect(putRes.status).toBe(405);

      // 2. OAuth tool called without token -> 401 + RFC 9728 WWW-Authenticate header
      const unauthInvoice = await protectedMcpHandler(
        new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 7,
            method: "tools/call",
            params: { name: "create_invoice" },
          }),
        }),
      );
      expect(unauthInvoice.status).toBe(401);
      expect(unauthInvoice.headers.get("www-authenticate")).toContain(
        'resource_metadata="https://mcp.merchant.test/.well-known/oauth-protected-resource"',
      );
      expect(unauthInvoice.headers.get("www-authenticate")).toContain('scope="invoices:write"');

      // 3. OAuth tool called with valid JWT but missing invoices:write scope -> 403 insufficient_scope
      const readOnlyJwt = await mintJwt({
        key: oauthKey,
        claims: {
          iss: "https://auth.merchant.test",
          aud: "https://mcp.merchant.test",
          sub: "user_1",
          scope: "invoices:read",
        },
      });
      const insufficientScopeRes = await protectedMcpHandler(
        new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${readOnlyJwt}`,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 8,
            method: "tools/call",
            params: { name: "create_invoice" },
          }),
        }),
      );
      expect(insufficientScopeRes.status).toBe(403);
      expect(insufficientScopeRes.headers.get("www-authenticate")).toContain('error="insufficient_scope"');

      // 4. Signature-protected prompt without signature -> 403 + Accept-Signature challenge
      const unsignedPrompt = await protectedMcpHandler(
        new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: "req-9",
            method: "prompts/get",
            params: { name: "system_audit" },
          }),
        }),
      );
      expect(unsignedPrompt.status).toBe(403);
      expect(unsignedPrompt.headers.get("accept-signature")).toContain('tag="web-bot-auth"');

      // 5. JSON-RPC batch where op #1 (search_docs) is allowed, but op #2 (system_audit) is denied -> fails on id: "op-2"!
      const mixedBatchRes = await protectedMcpHandler(
        new Request("https://mcp.merchant.test/mcp", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify([
            { jsonrpc: "2.0", id: "op-1", method: "tools/call", params: { name: "search_docs" } },
            { jsonrpc: "2.0", id: "op-2", method: "prompts/get", params: { name: "system_audit" } },
          ]),
        }),
      );
      expect(mixedBatchRes.status).toBe(403);
      const mixedBody = (await mixedBatchRes.json()) as { id: string };
      expect(mixedBody.id).toBe("op-2");

      // 6. Signed JSON-RPC batch with both operations authorized -> 200 OK
      const signer = createAgentBouncerSigner({
        privateJwk: agentKey.privateJwk,
        signatureAgent: "https://runner.merchant.test",
      });
      const signedBatchReq = await signer.signJson({
        url: "https://mcp.merchant.test/mcp",
        method: "POST",
        json: [
          { jsonrpc: "2.0", id: "op-1", method: "tools/call", params: { name: "search_docs" } },
          { jsonrpc: "2.0", id: "op-2", method: "prompts/get", params: { name: "system_audit" } },
        ],
      });

      const okBatchRes = await protectedMcpHandler(signedBatchReq);
      expect(okBatchRes.status).toBe(200);
      expect(await okBatchRes.json()).toEqual({
        ok: true,
        ops: [
          { action: "tools/call", tool: "search_docs" },
          { action: "prompts/get", tool: "prompt:system_audit" },
        ],
        hasBody: true,
      });
    } finally {
      await bouncer.close();
    }
  });
});