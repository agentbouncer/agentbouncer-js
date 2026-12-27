///tests/ucp-acp-commerce.test.ts
import { createHmac } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  MemoryIdempotencyStore,
  buildAcpDiscoveryDocument,
  buildUcpDiscoveryProfile,
  createCommerceMcpRouter,
  signAcpOrderWebhook,
  signUcpOrderWebhook,
  verifyAcpWebhookSignature,
  withCommerceMcpProtection,
  type CommerceAuditReceipt,
} from "../src/commerce.js";
import {
  createAgentBouncer,
  createAgentBouncerSigner,
  createContentDigest,
  generateEd25519JwkPair,
  generateEs256JwkPair,
} from "../src/index.js";
import { deriveRfc9421Components, loadPrivateJwkSigner, sfString } from "../src/jwk-crypto.js";
import { buildTestBundle, mintJwt, signTestBundle } from "./helpers/fixtures.js";

function buildSimulatedGoogleUcpMcpRequest(params: {
  url: string;
  googlePrivateJwk: Record<string, unknown>;
  kid: string;
  rpcBody: Record<string, unknown>;
  profileUrl?: string;
  accessToken?: string;
  idempotencyKey?: string;
  clientIp?: string;
}): Request {
  const rawBody = JSON.stringify(params.rpcBody);
  const contentDigest = createContentDigest(rawBody);
  const idemKey = params.idempotencyKey ?? "idem-google-123";
  const profileUrl = params.profileUrl ?? "https://ucp.goog/profiles/2026-04-08/ucp.json";
  const nowSec = Math.floor(Date.now() / 1000);

  const headers = new Headers({
    "content-type": "application/json",
    "content-digest": contentDigest,
    "ucp-agent": `profile="${profileUrl}"`,
    "idempotency-key": idemKey,
    "user-agent": "Google-UCP/1.0",
    "x-forwarded-for": params.clientIp ?? "66.249.66.10",
  });

  if (params.accessToken) {
    headers.set("authorization", `Bearer ${params.accessToken}`);
  }

  const derived = deriveRfc9421Components(params.url, "POST");
  const covered = [
    "@method",
    "@path",
    "@authority",
    ...(new URL(params.url).search ? ["@query"] : []),
    "content-type",
    ...(params.accessToken ? ["authorization"] : []),
    "content-digest",
    "idempotency-key",
  ];

  const sigParams =
    `(${covered.map((c) => sfString(c)).join(" ")})` +
    `;created=${nowSec};expires=${nowSec + 60};keyid=${sfString(params.kid)};alg="ecdsa-p256-sha256";tag="ucp-rest-request"`;

  const baseLines = covered.map((c) => `${sfString(c)}: ${c.startsWith("@") ? derived[c]! : headers.get(c)!}`);
  baseLines.push(`"@signature-params": ${sigParams}`);

  const { sign } = loadPrivateJwkSigner(params.googlePrivateJwk);
  const sigB64 = Buffer.from(sign(new TextEncoder().encode(baseLines.join("\n")))).toString("base64");

  headers.set("signature-input", `sig-ucp=${sigParams}`);
  headers.set("signature", `sig-ucp=:${sigB64}:`);

  return new Request(params.url, {
    method: "POST",
    headers,
    body: rawBody,
  });
}

describe("Google UCP (2026-08-25 & Dec 2026 MCP Beta) + OpenAI/Stripe/Meta ACP (2026-04-17)", () => {
  it("verifies live Google UCP ES256 `sig-ucp` requests (covering Authorization, excluding UCP-Agent) with dynamic key caching & Tier-1 green corridor", async () => {
    const bundleKey = generateEd25519JwkPair("bnd-ucp-1");
    const googleKey = generateEs256JwkPair("goog-ucp-2026-k1");
    const oauthKey = generateEs256JwkPair("shop-oauth-k1");

    const bundle = buildTestBundle({
      projectId: "proj_shop_1",
      project: {
        id: "proj_shop_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "allow-public-discovery",
              name: "Public MCP discovery",
              effect: "ALLOW",
              actions: ["initialize", "tools/list", "ping"],
              tools: ["*"],
              credential: "public",
            },
            {
              id: "allow-public-catalog",
              name: "Public catalog search tools",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["search_catalog", "lookup_catalog", "get_product"],
              credential: "public",
            },
            {
              id: "allow-ucp-or-acp-checkout",
              name: "Allow Google UCP Tier-1 or ACP checkout",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: [
                "create_checkout",
                "complete_checkout",
                "create_checkout_session",
                "complete_checkout_session",
              ],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
            },
          ],
        },
        ddos: {
          enabled: true,
          windowSeconds: 60,
          maxRequestsPerIp: 2,
          verifiedMaxRequestsPerIp: 3,
          autoBlockMinutes: 15,
          blockedIps: [],
        },
      },
      oauthIssuers: [
        {
          issuer: "https://auth.shop.test",
          audience: "https://shop.test",
          algorithms: ["ES256"],
          tokenType: "at+jwt",
          requiredScopes: [],
          jwks: { keys: [oauthKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
    });

    const signedBundle = await signTestBundle(bundle, {
      kid: bundleKey.publicJwk.kid,
      publicJwk: bundleKey.publicJwk,
      privateJwk: bundleKey.privateJwk,
    });

    let ucpProfileFetchCount = 0;
    const mockFetch: typeof globalThis.fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/policy-bundle")) {
        return new Response(null, { status: 304 });
      }
      if (url === "https://ucp.goog/profiles/2026-04-08/ucp.json") {
        ucpProfileFetchCount += 1;
        return new Response(
          JSON.stringify({
            ucp: { version: "2026-04-08" },
            signing_keys: [googleKey.publicJwk],
          }),
          {
            status: 200,
            headers: {
              "content-type": "application/json",
              "cache-control": "public, max-age=3600",
            },
          },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_shop",
      projectId: "proj_shop_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.publicJwk.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: mockFetch,
      rateLimit: {
        trustProxyHeaders: true,
        maxRequestsPerIp: 2,
        verifiedMaxRequestsPerIp: 3,
      },
      acp: {
        enabled: true,
        bearerTokens: ["acp_live_openai_stripe_secret"],
      },
    });

    const capturedReceipts: CommerceAuditReceipt[] = [];
    let completedOrderCount = 0;

    const merchantKey = generateEs256JwkPair("merchant-ucp-k1");
    const router = createCommerceMcpRouter({
      searchCatalog: async (args) => ({
        items: [{ id: "sku_air_1", title: `Running Shoes (${String(args.query ?? "all")})`, price: 12900, currency: "USD" }],
      }),
      createCheckout: async (args, ctx) => {
        capturedReceipts.push(ctx.receipt);
        return {
          ucp: { version: "2026-08-25", capabilities: { "dev.ucp.shopping.checkout": [{ version: "2026-08-25" }] } },
          id: "chk_1001",
          status: "ready_for_complete",
          currency: "USD",
          line_items: args.line_items ?? [],
        };
      },
      completeCheckout: async (_args, ctx) => {
        completedOrderCount += 1;
        capturedReceipts.push(ctx.receipt);
        return {
          id: "chk_1001",
          status: "completed",
          order: { id: `ord_${completedOrderCount}`, permalink_url: "https://shop.test/orders/1" },
          audit_receipt_id: ctx.receipt.receiptId,
        };
      },
    });

    const handler = withCommerceMcpProtection(bouncer, router.handleRequest, {
      idempotencyStore: new MemoryIdempotencyStore(),
      requireIdempotencyOnMutations: true,
      ucpDiscovery: {
        mcpEndpoint: "https://shop.test/mcp",
        publicKeys: [merchantKey.publicJwk],
        enableCatalog: true,
        enableCheckout: true,
        includeLegacySigningKeys: true,
      },
      acpDiscovery: {
        mcpEndpoint: "https://shop.test/mcp",
        supportedCurrencies: ["USD", "EUR"],
      },
    });

    try {
      // 1. Discovery endpoints: /.well-known/ucp (NO .json) and /.well-known/acp.json (WITH .json)
      const ucpWellKnownRes = await handler(new Request("https://shop.test/.well-known/ucp"));
      expect(ucpWellKnownRes.status).toBe(200);
      const ucpManifest = (await ucpWellKnownRes.json()) as {
        ucp: { version: string; services: { "dev.ucp.shopping": Array<{ transport: string }> } };
        keys: Array<{ kid: string }>;
      };
      expect(ucpManifest.ucp.version).toBe("2026-08-25");
      expect(ucpManifest.ucp.services["dev.ucp.shopping"][0]?.transport).toBe("mcp");
      expect(ucpManifest.keys[0]?.kid).toBe("merchant-ucp-k1");

      const acpWellKnownRes = await handler(new Request("https://shop.test/.well-known/acp.json"));
      expect(acpWellKnownRes.status).toBe(200);
      const acpManifest = (await acpWellKnownRes.json()) as { protocol: { name: string; version: string } };
      expect(acpManifest.protocol).toEqual(
        expect.objectContaining({ name: "acp", version: "2026-04-17" }),
      );

      // 2. Linked-Account OAuth JWT + Google UCP ES256 sig-ucp covering Authorization header!
      const userJwt = await mintJwt({
        key: { kid: oauthKey.publicJwk.kid, publicJwk: oauthKey.publicJwk, privateJwk: oauthKey.privateJwk },
        claims: { iss: "https://auth.shop.test", aud: "https://shop.test", sub: "buyer_42" },
      });

      // Burst 5 Google UCP requests from the SAME shared Google egress IP (66.249.66.10, limit=3!)
      for (let i = 1; i <= 5; i += 1) {
        const googleCreateReq = buildSimulatedGoogleUcpMcpRequest({
          url: "https://shop.test/mcp",
          googlePrivateJwk: googleKey.privateJwk,
          kid: googleKey.publicJwk.kid,
          accessToken: userJwt,
          idempotencyKey: `idem-create-${i}`,
          clientIp: "66.249.66.10",
          rpcBody: {
            jsonrpc: "2.0",
            id: i,
            method: "tools/call",
            params: {
              name: "create_checkout",
              arguments: {
                meta: {
                  "ucp-agent": { profile: "https://www.google.com" },
                  "idempotency-key": `idem-create-${i}`,
                },
                line_items: [{ id: "sku_air_1", quantity: 1 }],
              },
            },
          },
        });

        const res = await handler(googleCreateReq);
        expect(res.status).toBe(200);
        const body = (await res.json()) as {
          result: { structuredContent: { id: string; status: string }; content: Array<{ text: string }> };
        };
        expect(body.result.structuredContent.status).toBe("ready_for_complete");
        expect(JSON.parse(body.result.content[0]!.text).id).toBe("chk_1001");
      }

      expect(ucpProfileFetchCount).toBe(1);
      expect(capturedReceipts[0]?.protocol).toBe("google_ucp");
      expect(capturedReceipts[0]?.providerSlug).toBe("google-ucp");
      expect(capturedReceipts[0]?.contentDigestCovered).toBe(true);

      // 3. 24h Idempotency Guard on complete_checkout:
      const completeReq1 = buildSimulatedGoogleUcpMcpRequest({
        url: "https://shop.test/mcp",
        googlePrivateJwk: googleKey.privateJwk,
        kid: googleKey.publicJwk.kid,
        idempotencyKey: "idem-complete-999",
        rpcBody: {
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "complete_checkout",
            arguments: { id: "chk_1001", payment: { token: "gpay_tok_1" } },
          },
        },
      });
      const compRes1 = await handler(completeReq1);
      expect(compRes1.status).toBe(200);
      expect(completedOrderCount).toBe(1);

      const completeRetry = buildSimulatedGoogleUcpMcpRequest({
        url: "https://shop.test/mcp",
        googlePrivateJwk: googleKey.privateJwk,
        kid: googleKey.publicJwk.kid,
        idempotencyKey: "idem-complete-999",
        rpcBody: {
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "complete_checkout",
            arguments: { id: "chk_1001", payment: { token: "gpay_tok_1" } },
          },
        },
      });
      const compResRetry = await handler(completeRetry);
      expect(compResRetry.status).toBe(200);
      expect(compResRetry.headers.get("idempotent-replayed")).toBe("true");
      expect(completedOrderCount).toBe(1);

      const completeMutated = buildSimulatedGoogleUcpMcpRequest({
        url: "https://shop.test/mcp",
        googlePrivateJwk: googleKey.privateJwk,
        kid: googleKey.publicJwk.kid,
        idempotencyKey: "idem-complete-999",
        rpcBody: {
          jsonrpc: "2.0",
          id: 12,
          method: "tools/call",
          params: {
            name: "complete_checkout",
            arguments: { id: "chk_1001", payment: { token: "DIFFERENT_TOKEN" } },
          },
        },
      });
      const compResConflict = await handler(completeMutated);
      expect(compResConflict.status).toBe(409);

      // 4. OpenAI / Stripe / Meta ACP (2026-04-17) call using opaque ACP Bearer token + API-Version + Idempotency-Key
      const acpReq = new Request("https://shop.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer acp_live_openai_stripe_secret",
          "api-version": "2026-04-17",
          "idempotency-key": "acp-idem-777",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "acp-1",
          method: "tools/call",
          params: {
            name: "create_checkout_session",
            arguments: { line_items: [{ id: "sku_air_1", quantity: 2 }] },
          },
        }),
      });
      const acpRes = await handler(acpReq);
      expect(acpRes.status).toBe(200);
      expect(capturedReceipts.at(-1)?.protocol).toBe("acp");

      // Wrong ACP Bearer token -> immediately denied (403)
      const badAcpReq = new Request("https://shop.test/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer wrong_secret",
          "api-version": "2026-04-17",
          "idempotency-key": "acp-idem-778",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "acp-2",
          method: "tools/call",
          params: { name: "create_checkout_session", arguments: {} },
        }),
      });
      expect((await handler(badAcpReq)).status).toBe(403);

      // 5. SSRF attempt in UCP-Agent header -> rejected with 401 key_not_found without fetching private IP!
      const ssrfReq = buildSimulatedGoogleUcpMcpRequest({
        url: "https://shop.test/mcp",
        googlePrivateJwk: googleKey.privateJwk,
        kid: googleKey.publicJwk.kid,
        profileUrl: "https://127.0.0.1/.well-known/ucp",
        rpcBody: {
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "create_checkout", arguments: {} },
        },
      });
      const ssrfRes = await handler(ssrfReq);
      expect(ssrfRes.status).toBe(401);
      const ssrfErr = (await ssrfRes.json()) as { errors: Array<{ code: string }> };
      expect(ssrfErr.errors[0]?.code).toBe("key_not_found");
    } finally {
      await bouncer.close();
    }
  });

  it("supports dual-signed requests (sig1 web-bot-auth + sig-ucp) and signs outbound UCP & ACP order webhooks", async () => {
    const bundleKey = generateEd25519JwkPair("bnd-dual");
    const merchantUcpKey = generateEs256JwkPair("merchant-webhook-k1");

    const bundle = buildTestBundle({
      providers: [
        {
          id: "prov_merchant",
          slug: "my-store",
          name: "My Store",
          kind: "MERCHANT",
          tier: "TIER_1",
          status: "VERIFIED",
          isTrusted: true,
          trustScore: 95,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 95,
          signatureAgent: "https://shop.test",
          keys: [
            {
              kid: merchantUcpKey.publicJwk.kid,
              jwk: merchantUcpKey.publicJwk,
              alg: "ES256",
              notBefore: null,
              expiresAt: null,
            },
          ],
          passports: [],
        },
      ],
    });
    const signedBundle = await signTestBundle(bundle, {
      kid: bundleKey.publicJwk.kid,
      publicJwk: bundleKey.publicJwk,
      privateJwk: bundleKey.privateJwk,
    });

    const bouncer = await createAgentBouncer({
      apiKey: "ab_test",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.publicJwk.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    try {
      const ucpWebhookReq = signUcpOrderWebhook({
        url: "https://shoppingdataintegration.googleapis.com/v1/orders/webhooks?partner=123",
        merchantProfileUrl: "https://shop.test/.well-known/ucp",
        privateJwk: merchantUcpKey.privateJwk,
        payload: {
          event_type: "order.shipped",
          order: { id: "ord_1", status: "shipped" },
        },
      });

      expect(ucpWebhookReq.headers.get("ucp-agent")).toBe('profile="https://shop.test/.well-known/ucp"');
      expect(ucpWebhookReq.headers.get("webhook-id")).toBeTruthy();
      expect(ucpWebhookReq.headers.get("webhook-timestamp")).toMatch(/^\d+$/);
      expect(ucpWebhookReq.headers.get("signature-input")).toContain("sig-ucp=");

      const verifiedWebhook = await bouncer.verify({ request: ucpWebhookReq });
      expect(verifiedWebhook.allowed).toBe(true);
      expect(verifiedWebhook.verified).toBe(true);
      expect(verifiedWebhook.provider?.slug).toBe("my-store");

      const freshUcpReq = signUcpOrderWebhook({
        url: "https://shoppingdataintegration.googleapis.com/v1/orders/webhooks?partner=123",
        merchantProfileUrl: "https://shop.test/.well-known/ucp",
        privateJwk: merchantUcpKey.privateJwk,
        payload: {
          event_type: "order.shipped",
          order: { id: "ord_1", status: "shipped" },
        },
      });

      const unknownSigner = createAgentBouncerSigner({
        privateJwk: generateEd25519JwkPair("unknown-wba-k").privateJwk,
        signatureAgent: "https://unknown.agent.test",
      });
      const wbaSigned = await unknownSigner.signJson({
        url: "https://shoppingdataintegration.googleapis.com/v1/orders/webhooks?partner=123",
        json: { event_type: "order.shipped", order: { id: "ord_1", status: "shipped" } },
      });

      const dualHeaders = new Headers(freshUcpReq.headers);
      dualHeaders.set("signature-agent", wbaSigned.headers.get("signature-agent")!);
      dualHeaders.set(
        "signature-input",
        `${wbaSigned.headers.get("signature-input")!}, ${freshUcpReq.headers.get("signature-input")!}`,
      );
      dualHeaders.set(
        "signature",
        `${wbaSigned.headers.get("signature")!}, ${freshUcpReq.headers.get("signature")!}`,
      );

      const dualReq = new Request(freshUcpReq.url, {
        method: "POST",
        headers: dualHeaders,
        body: await freshUcpReq.clone().text(),
      });
      const dualVerified = await bouncer.verify({ request: dualReq });
      expect(dualVerified.allowed).toBe(true);
      expect(dualVerified.tag).toBe("ucp-rest-request");

      const acpWebhookSecret = "whsec_acp_test_secret_2026";
      const acpWebhookReq = signAcpOrderWebhook({
        url: "https://platform.openai.test/acp/webhooks/orders",
        webhookSecret: acpWebhookSecret,
        timestampSeconds: 1766750000,
        payload: { type: "order_update", data: { id: "ord_1", status: "fulfilled" } },
      });

      const acpBodyText = await acpWebhookReq.text();
      const expectedMac = createHmac("sha256", acpWebhookSecret)
        .update(`1766750000.${acpBodyText}`, "utf8")
        .digest("hex");
      expect(acpWebhookReq.headers.get("merchant-signature")).toBe(`t=1766750000,v1=${expectedMac}`);
      expect(acpWebhookReq.headers.get("api-version")).toBe("2026-04-17");

      expect(
        verifyAcpWebhookSignature({
          rawBody: acpBodyText,
          merchantSignatureHeader: acpWebhookReq.headers.get("merchant-signature"),
          webhookSecret: acpWebhookSecret,
          nowSeconds: 1766750050,
        }),
      ).toBe(true);

      expect(
        verifyAcpWebhookSignature({
          rawBody: `${acpBodyText}tampered`,
          merchantSignatureHeader: acpWebhookReq.headers.get("merchant-signature"),
          webhookSecret: acpWebhookSecret,
          nowSeconds: 1766750050,
        }),
      ).toBe(false);
    } finally {
      await bouncer.close();
    }

    expect(() => buildUcpDiscoveryProfile({ publicKeys: [] })).toThrow(/mcpEndpoint or restEndpoint/);
    expect(() => buildAcpDiscoveryDocument({})).toThrow(/At least one transport/);
  });
});