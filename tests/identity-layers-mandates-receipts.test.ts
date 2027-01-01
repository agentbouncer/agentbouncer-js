//SDK/tests/identity-layers-mandates-receipts.test.ts
import { randomUUID } from "node:crypto";
import { CompactSign, importJWK } from "jose";
import { describe, expect, it, vi } from "vitest";
import {
  canonicalizeJcs,
  computeJwkThumbprintSync,
  computePrincipalAnchorHash,
  createAgentBouncer,
  createCommerceMcpRouter,
  createContentDigest,
  generateEd25519JwkPair,
  verifyAuditReceiptOffline,
  withCommerceMcpProtection,
  type CommerceAuditReceipt,
} from "../src/index.js";
import { deriveRfc9421Components, loadPrivateJwkSigner, sfString } from "../src/jwk-crypto.js";
import { buildTestBundle, createEd25519KeyPair, createEs256KeyPair, mintJwt, signTestBundle } from "./helpers/fixtures.js";

function buildCustomSignedRequest(params: {
  url: string;
  method?: string;
  bodyText?: string;
  signatureAgent: string;
  privateJwk: Record<string, unknown>;
  kid: string;
  tag?: string;
  nonce?: string | null;
  windowSeconds?: number;
  extraHeaders?: Record<string, string>;
}): Request {
  const method = (params.method ?? "POST").toUpperCase();
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + (params.windowSeconds ?? 120);
  const tag = params.tag ?? "web-bot-auth";
  const effectiveNonce = params.nonce === undefined ? randomUUID() : params.nonce;
  const bodyDigest =
    params.bodyText !== undefined ? createContentDigest(new TextEncoder().encode(params.bodyText)) : null;

  const headers = new Headers(params.extraHeaders);
  headers.set("signature-agent", sfString(params.signatureAgent));
  if (params.bodyText !== undefined && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  if (bodyDigest) {
    headers.set("content-digest", bodyDigest);
  }

  const covered = ["@method", "@authority", "@path", "signature-agent", ...(bodyDigest ? ["content-digest"] : [])];
  const derived = deriveRfc9421Components(params.url, method);

  const sigParams =
    `(${covered.map((c) => sfString(c)).join(" ")})` +
    `;created=${nowSec};expires=${expSec};keyid=${sfString(params.kid)};alg="ed25519";tag=${sfString(tag)}` +
    (effectiveNonce ? `;nonce=${sfString(effectiveNonce)}` : "");

  const baseLines = covered.map((c) => `${sfString(c)}: ${c.startsWith("@") ? derived[c]! : headers.get(c)!}`);
  baseLines.push(`"@signature-params": ${sigParams}`);

  const { sign } = loadPrivateJwkSigner(params.privateJwk);
  const sigB64 = Buffer.from(sign(new TextEncoder().encode(baseLines.join("\n")))).toString("base64");

  headers.set("signature-input", `sig1=${sigParams}`);
  headers.set("signature", `sig1=:${sigB64}:`);

  return new Request(params.url, {
    method,
    headers,
    ...(params.bodyText !== undefined ? { body: params.bodyText } : {}),
  });
}

describe("Three-layer identity, Visa TAP, stateless cnf.jwk passports, intent mandates, threat deltas, and signed JCS audit receipts", () => {
  it("verifies Visa TAP (480s window + nonce) and Mastercard Agent Pay tags while enforcing replay protection", async () => {
    const bundleKey = createEd25519KeyPair("bnd-tap-1");
    const agentKey = generateEd25519JwkPair("tap-agent-k1");

    const bundle = buildTestBundle({
      providers: [
        {
          id: "prov_visa_partner",
          slug: "visa-tap-agent",
          name: "Visa TAP Shopping Agent",
          kind: "AGENT_PLATFORM",
          tier: "TIER_1",
          status: "RECOGNIZED",
          isTrusted: true,
          isMultiTenant: true,
          sybilResistance: "HIGH",
          trustScore: 95,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 95,
          signatureAgent: "https://agent.visa-partner.test",
          keys: [
            {
              kid: agentKey.publicJwk.kid,
              jwk: agentKey.publicJwk,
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
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_tap",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    try {
      const tapReq = buildCustomSignedRequest({
        url: "https://shop.test/checkout",
        method: "POST",
        bodyText: JSON.stringify({ orderId: "ord_77" }),
        signatureAgent: "https://agent.visa-partner.test",
        privateJwk: agentKey.privateJwk,
        kid: agentKey.publicJwk.kid,
        tag: "agent-payer-auth",
        nonce: "tap-nonce-001",
        windowSeconds: 450,
      });

      const verifiedTap = await bouncer.verify({ request: tapReq.clone() });
      expect(verifiedTap.allowed).toBe(true);
      expect(verifiedTap.request?.protocol).toBe("visa_tap");
      expect(verifiedTap.identityLayers?.intentMandate.kind).toBe("visa_tap_payer");
      expect(verifiedTap.identityLayers?.intentMandate.verified).toBe(true);

      const replayTap = await bouncer.verify({ request: tapReq.clone() });
      expect(replayTap.allowed).toBe(false);
      expect(replayTap.reason).toBe("replay_detected");

      const mcReq = buildCustomSignedRequest({
        url: "https://shop.test/checkout",
        method: "POST",
        bodyText: JSON.stringify({ orderId: "ord_78" }),
        signatureAgent: "https://agent.visa-partner.test",
        privateJwk: agentKey.privateJwk,
        kid: agentKey.publicJwk.kid,
        tag: "agent-pay-auth",
        nonce: null,
        windowSeconds: 240,
      });
      const verifiedMc = await bouncer.verify({ request: mcReq });
      expect(verifiedMc.allowed).toBe(true);
      expect(verifiedMc.request?.protocol).toBe("mastercard_agent_pay");
    } finally {
      await bouncer.close();
    }
  });

  it("verifies long-tail agents offline via stateless cnf.jwk passports and enforces threatDelta key/principal sanctions", async () => {
    const bundleKey = createEd25519KeyPair("bnd-stateless");
    const issuerKey = createEd25519KeyPair("pp-issuer-ed");
    const longTailAgent = generateEd25519JwkPair("longtail-k1");
    const revokedAgent = generateEd25519JwkPair("revoked-k1");

    const sanctionedAnchor = "anc_sanctioned_actor_99";

    const bundle = buildTestBundle({
      passportIssuers: [
        {
          issuer: "https://control.agentbouncer.test",
          schemes: ["agentbouncer_passport"],
          algorithms: ["EdDSA"],
          jwks: { keys: [issuerKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      providers: [],
      threatDelta: {
        sequence: "42",
        revokedKeyLocators: [`https://revoked.company.test\0${revokedAgent.publicJwk.kid}`],
        sanctionedPrincipals: [
          {
            anchorId: sanctionedAnchor,
            action: "BLOCK",
            abuseScore: 95,
            expiresAt: null,
          },
        ],
        revokedMandateIds: [],
      },
    });

    const signedBundle = await signTestBundle(bundle, bundleKey);
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_stateless",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    try {
      const passportJwt = await mintJwt({
        key: issuerKey,
        alg: "EdDSA",
        typ: "agent-passport+jwt",
        claims: {
          iss: "https://control.agentbouncer.test",
          sub: "provider:german-b2b-logistics",
          aud: "*",
          passport_scheme: "agentbouncer_passport",
          sig_agent: "https://agent.german-logistics.test",
          tier: "TIER_2",
          score: 81,
          sybil_resistance: "MEDIUM",
          domain_age_days: 1500,
          anchor_id: "anc_clean_german_org",
          cnf: {
            jkt: computeJwkThumbprintSync(longTailAgent.publicJwk),
            jwk: longTailAgent.publicJwk,
          },
        },
      });

      const okReq = buildCustomSignedRequest({
        url: "https://api.supplier.test/orders",
        method: "POST",
        bodyText: JSON.stringify({ po: "PO-100" }),
        signatureAgent: "https://agent.german-logistics.test",
        privateJwk: longTailAgent.privateJwk,
        kid: longTailAgent.publicJwk.kid,
        extraHeaders: { "agent-passport": passportJwt },
      });

      const okRes = await bouncer.verify({ request: okReq });
      expect(okRes.allowed).toBe(true);
      expect(okRes.provider?.tier).toBe("TIER_2");
      expect(okRes.identityLayers?.runner.kind).toBe("stateless_passport");
      expect(okRes.identityLayers?.principal.anchorId).toBe("anc_clean_german_org");

      const sanctionedPassportJwt = await mintJwt({
        key: issuerKey,
        alg: "EdDSA",
        typ: "agent-passport+jwt",
        claims: {
          iss: "https://control.agentbouncer.test",
          sub: "provider:bad-actor",
          aud: "*",
          passport_scheme: "agentbouncer_passport",
          sig_agent: "https://agent.bad-actor.test",
          anchor_id: sanctionedAnchor,
          cnf: {
            jkt: computeJwkThumbprintSync(longTailAgent.publicJwk),
            jwk: longTailAgent.publicJwk,
          },
        },
      });

      const sanctionedReq = buildCustomSignedRequest({
        url: "https://api.supplier.test/orders",
        method: "POST",
        bodyText: "{}",
        signatureAgent: "https://agent.bad-actor.test",
        privateJwk: longTailAgent.privateJwk,
        kid: longTailAgent.publicJwk.kid,
        extraHeaders: { "agent-passport": sanctionedPassportJwt },
      });

      const blockedRes = await bouncer.verify({ request: sanctionedReq });
      expect(blockedRes.allowed).toBe(false);

      const revokedKeyReq = buildCustomSignedRequest({
        url: "https://api.supplier.test/orders",
        method: "POST",
        bodyText: "{}",
        signatureAgent: "https://revoked.company.test",
        privateJwk: revokedAgent.privateJwk,
        kid: revokedAgent.publicJwk.kid,
      });

      const revokedRes = await bouncer.verify({ request: revokedKeyReq });
      expect(revokedRes.allowed).toBe(false);
      expect(revokedRes.reason).toBe("key_revoked");
    } finally {
      await bouncer.close();
    }
  });

  it("separates multi-tenant TIER_1 runner from principal/mandate rules, throttles per-principal bursts, and signs JCS audit receipts", async () => {
    const bundleKey = createEd25519KeyPair("bnd-commerce-v2");
    const openaiKey = generateEd25519JwkPair("chatgpt-k1");
    const oauthKey = createEs256KeyPair("shop-oauth");
    const mandateIssuerKey = createEd25519KeyPair("mandate-issuer");
    const merchantReceiptKey = generateEd25519JwkPair("merchant-receipt-k1");

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "soft-cart",
              name: "Allow multi-tenant runner on create_checkout without mandate",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["create_checkout"],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
            },
            {
              id: "strict-finalize",
              name: "Require principal anchor and constrained intent mandate on complete_checkout",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["complete_checkout"],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
              minPrincipalSybilResistance: "MEDIUM",
              requireIntentMandate: true,
            },
          ],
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
      passportIssuers: [
        {
          issuer: "https://control.agentbouncer.test",
          schemes: ["agentbouncer_passport"],
          algorithms: ["EdDSA"],
          jwks: { keys: [mandateIssuerKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      providers: [
        {
          id: "prov_openai",
          slug: "chatgpt",
          name: "ChatGPT",
          kind: "AGENT_PLATFORM",
          tier: "TIER_1",
          status: "RECOGNIZED",
          isTrusted: true,
          isMultiTenant: true,
          sybilResistance: "HIGH",
          trustScore: 95,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 95,
          signatureAgent: "https://chatgpt.com",
          keys: [
            {
              kid: openaiKey.publicJwk.kid,
              jwk: openaiKey.publicJwk,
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
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_v2",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      receiptSigningJwk: merchantReceiptKey.privateJwk,
      syncMode: "request",
      rateLimit: {
        windowMs: 60_000,
        maxRequestsPerIp: 10,
        verifiedMaxRequestsPerIp: 50,
        maxRequestsPerPrincipal: 3,
      },
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    const capturedReceipts: CommerceAuditReceipt[] = [];
    const router = createCommerceMcpRouter(
      {
        createCheckout: async () => ({ id: "chk_1", status: "open" }),
        completeCheckout: async (_args, ctx) => {
          capturedReceipts.push(ctx.receipt);
          return { id: "chk_1", status: "completed", receiptId: ctx.receipt.receiptId };
        },
      },
      {
        merchantOrigin: "https://shop.test",
        receiptSigningJwk: merchantReceiptKey.privateJwk,
      },
    );
    const protectedHandler = withCommerceMcpProtection(bouncer, router.handleRequest);

    try {
      const anonCreateRpc = JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "create_checkout", arguments: { items: ["sku_1"] } },
      });
      const softRes = await protectedHandler(
        buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCreateRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
        }),
      );
      expect(softRes.status).toBe(200);

      const anonCompleteRpc = JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "complete_checkout", arguments: { id: "chk_1", total: 9900 } },
      });
      const deniedNoPrincipal = await protectedHandler(
        buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCompleteRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
        }),
      );
      expect(deniedNoPrincipal.status).toBe(403);
      const deniedJson = (await deniedNoPrincipal.json()) as { error: { data: { reason: string } } };
      expect(deniedJson.error.data.reason).toBe("principal_anchor_required");

      const buyerAJwt = await mintJwt({
        key: oauthKey,
        claims: { iss: "https://auth.shop.test", aud: "https://shop.test", sub: "buyer_A" },
      });
      const buyerBJwt = await mintJwt({
        key: oauthKey,
        claims: { iss: "https://auth.shop.test", aud: "https://shop.test", sub: "buyer_B" },
      });

      const mandateJwt = await mintJwt({
        key: mandateIssuerKey,
        alg: "EdDSA",
        claims: {
          iss: "https://control.agentbouncer.test",
          aud: "shop.test",
          jti: "mandate_chk_1",
          cnf: { jkt: computeJwkThumbprintSync(openaiKey.publicJwk) },
          constraints: {
            allowed_tools: ["complete_checkout"],
            max_amount_minor: "15000",
            currency: "USD",
          },
        },
      });

      const overAmountCheck = await bouncer.verify({
        request: buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCompleteRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: {
            authorization: `Bearer ${buyerAJwt}`,
            "agent-intent-mandate": mandateJwt,
          },
        }),
        action: "tools/call",
        tool: "complete_checkout",
        requestedAmountMinor: 25000,
        requestedCurrency: "USD",
      });
      expect(overAmountCheck.allowed).toBe(false);
      expect(overAmountCheck.reason).toBe("amount_exceeds_mandate_max");

      const validCompleteRes = await protectedHandler(
        buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCompleteRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: {
            authorization: `Bearer ${buyerAJwt}`,
            "agent-intent-mandate": mandateJwt,
          },
        }),
      );
      expect(validCompleteRes.status).toBe(200);

      const issuedReceipt = capturedReceipts[0];
      expect(issuedReceipt?.receiptJws).toBeTruthy();
      expect(issuedReceipt?.v2?.principal.anchorId).toBe(
        computePrincipalAnchorHash("oauth", "https://auth.shop.test", "buyer_A"),
      );
      expect(issuedReceipt?.v2?.intentMandate.popBoundToRunner).toBe(true);

      expect(canonicalizeJcs({ total: 9900, id: "chk_1" })).toBe(canonicalizeJcs({ id: "chk_1", total: 9900 }));

      const verifiedOffline = verifyAuditReceiptOffline({
        receiptJws: issuedReceipt!.receiptJws!,
        publicJwk: merchantReceiptKey.publicJwk,
        expectedArguments: { total: 9900, id: "chk_1" },
      });
      expect(verifiedOffline.valid).toBe(true);
      expect(verifiedOffline.argumentsMatched).toBe(true);

      const tamperedOffline = verifyAuditReceiptOffline({
        receiptJws: issuedReceipt!.receiptJws!,
        publicJwk: merchantReceiptKey.publicJwk,
        expectedArguments: { total: 9901, id: "chk_1" },
      });
      expect(tamperedOffline.valid).toBe(false);
      expect(tamperedOffline.reason).toBe("arguments_sha256_mismatch");

      for (let i = 0; i < 2; i += 1) {
        await bouncer.verify({
          clientIp: "203.0.113.10",
          action: "tools/call",
          tool: "create_checkout",
          request: buildCustomSignedRequest({
            url: "https://shop.test/mcp",
            bodyText: anonCreateRpc,
            signatureAgent: "https://chatgpt.com",
            privateJwk: openaiKey.privateJwk,
            kid: openaiKey.publicJwk.kid,
            extraHeaders: { authorization: `Bearer ${buyerAJwt}` },
          }),
        });
      }

      const throttledBuyerA = await bouncer.verify({
        clientIp: "203.0.113.10",
        action: "tools/call",
        tool: "create_checkout",
        request: buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCreateRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: { authorization: `Bearer ${buyerAJwt}` },
        }),
      });
      expect(throttledBuyerA.allowed).toBe(false);
      expect(throttledBuyerA.reason).toBe("rate_limit_exceeded");

      const unaffectedBuyerBOnSameCloudIp = await bouncer.verify({
        clientIp: "203.0.113.10",
        action: "tools/call",
        tool: "create_checkout",
        request: buildCustomSignedRequest({
          url: "https://shop.test/mcp",
          bodyText: anonCreateRpc,
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: { authorization: `Bearer ${buyerBJwt}` },
        }),
      });
      expect(unaffectedBuyerBOnSameCloudIp.allowed).toBe(true);
    } finally {
      await bouncer.close();
    }
  });

  it("hot-patches in-memory threat deltas without reloading policy bundle and dispatches threat signals", async () => {
    const bundleKey = createEd25519KeyPair("bnd-delta-1");
    const openaiKey = generateEd25519JwkPair("chatgpt-delta-k1");
    const oauthKey = createEs256KeyPair("shop-oauth-delta");

    const bundle = buildTestBundle({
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
      providers: [
        {
          id: "prov_openai",
          slug: "chatgpt",
          name: "ChatGPT",
          kind: "AGENT_PLATFORM",
          tier: "TIER_1",
          status: "RECOGNIZED",
          isTrusted: true,
          isMultiTenant: true,
          sybilResistance: "HIGH",
          trustScore: 95,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 95,
          signatureAgent: "https://chatgpt.com",
          keys: [
            {
              kid: openaiKey.publicJwk.kid,
              jwk: openaiKey.publicJwk,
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
    const badPrincipalAnchor = computePrincipalAnchorHash("oauth", "https://auth.shop.test", "fraudster_77");

    const signingKey = await importJWK(bundleKey.privateJwk, "EdDSA");
    const signedDelta = await new CompactSign(
      new TextEncoder().encode(
        JSON.stringify({
          issuer: "https://control.agentbouncer.test",
          sequence: "101",
          generatedAt: new Date().toISOString(),
          revokedKeyLocators: [],
          sanctionedPrincipals: [
            {
              anchorId: badPrincipalAnchor,
              action: "BLOCK",
              abuseScore: 100,
              expiresAt: null,
            },
          ],
          revokedMandateIds: [],
        }),
      ),
    )
      .setProtectedHeader({
        alg: "EdDSA",
        typ: "agentbouncer-threat-delta+jws",
        kid: bundleKey.kid,
      })
      .sign(signingKey);

    const reportedPayloads: Array<Record<string, unknown>> = [];
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_delta",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith("/api/v1/policy-bundle")) {
          return new Response(null, { status: 304 });
        }
        if (url.endsWith("/api/v1/threats/delta")) {
          return new Response(JSON.stringify({ ok: true, signedDelta }), {
            status: 200,
            headers: { "content-type": "application/json", etag: '"delta-101"' },
          });
        }
        if (url.endsWith("/api/v1/threats/report")) {
          reportedPayloads.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return new Response(
            JSON.stringify({
              ok: true,
              signalId: "sig_1",
              setJti: "set_1",
              proofVerified: true,
              sanctionTriggered: true,
              threatSequence: "101",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response("not found", { status: 404 });
      }),
    });

    try {
      const fraudsterJwt = await mintJwt({
        key: oauthKey,
        claims: { iss: "https://auth.shop.test", aud: "https://shop.test", sub: "fraudster_77" },
      });
      const honestJwt = await mintJwt({
        key: oauthKey,
        claims: { iss: "https://auth.shop.test", aud: "https://shop.test", sub: "honest_user_1" },
      });

      const beforeDelta = await bouncer.verify({
        request: buildCustomSignedRequest({
          url: "https://shop.test/orders",
          bodyText: "{}",
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: { authorization: `Bearer ${fraudsterJwt}` },
        }),
      });
      expect(beforeDelta.allowed).toBe(true);

      const reportRes = await bouncer.reportThreatSignal({
        category: "prompt_injection",
        severity: "critical",
        verification: beforeDelta,
      });
      expect(reportRes.ok).toBe(true);
      expect(reportedPayloads[0]?.targetPrincipalAnchorId).toBe(badPrincipalAnchor);

      await bouncer.refreshThreatDelta();

      const afterDeltaBlocked = await bouncer.verify({
        request: buildCustomSignedRequest({
          url: "https://shop.test/orders",
          bodyText: "{}",
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: { authorization: `Bearer ${fraudsterJwt}` },
        }),
      });
      expect(afterDeltaBlocked.allowed).toBe(false);
      expect(afterDeltaBlocked.reason).toBe("principal_blocked");

      const honestStillAllowed = await bouncer.verify({
        request: buildCustomSignedRequest({
          url: "https://shop.test/orders",
          bodyText: "{}",
          signatureAgent: "https://chatgpt.com",
          privateJwk: openaiKey.privateJwk,
          kid: openaiKey.publicJwk.kid,
          extraHeaders: { authorization: `Bearer ${honestJwt}` },
        }),
      });
      expect(honestStillAllowed.allowed).toBe(true);
    } finally {
      await bouncer.close();
    }
  });
  it("blocks JWT token confusion (passport replayed as mandate), blocks sanctioned stateless principals on public tools, and prevents high-abuse passport whitewashing", async () => {
    const bundleKey = createEd25519KeyPair("bnd-sec-audit");
    const sharedIssuerKey = createEd25519KeyPair("ab-master-issuer");
    const agentKey = generateEd25519JwkPair("agent-sec-k1");
    const abusiveAgentKey = generateEd25519JwkPair("abusive-k1");

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "public-catalog",
              name: "Public catalog search",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["search_catalog"],
              credential: "public",
            },
            {
              id: "mandate-gated-transfer",
              name: "Require explicit intent mandate",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["wire_funds"],
              credential: "signature",
              requireIntentMandate: true,
            },
            {
              id: "tier2-clean-only",
              name: "Require Tier 2 with maxAbuseScore 40",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["reserve_inventory"],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
              maxAbuseScore: 40,
            },
          ],
        },
      },
      passportIssuers: [
        {
          issuer: "https://control.agentbouncer.test",
          schemes: ["agentbouncer_passport"],
          algorithms: ["EdDSA"],
          jwks: { keys: [sharedIssuerKey.publicJwk] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      providers: [
        {
          id: "prov_normal",
          slug: "normal-agent",
          name: "Normal Agent",
          kind: "AI_AGENT",
          tier: "TIER_2",
          status: "VERIFIED",
          isTrusted: true,
          trustScore: 80,
          abuseScore: 0,
          identityConfidence: 80,
          securityPosture: 80,
          signatureAgent: "https://normal.agent.test",
          keys: [{ kid: agentKey.publicJwk.kid, jwk: agentKey.publicJwk, alg: "EdDSA", notBefore: null, expiresAt: null }],
          passports: [],
        },
        {
          id: "prov_abusive",
          slug: "abusive-agent",
          name: "Abusive Agent",
          kind: "AI_AGENT",
          tier: "TIER_3",
          status: "REGISTERED",
          isTrusted: false,
          trustScore: 10,
          abuseScore: 65,
          identityConfidence: 30,
          securityPosture: 50,
          signatureAgent: "https://abusive.agent.test",
          keys: [
            {
              kid: abusiveAgentKey.publicJwk.kid,
              jwk: abusiveAgentKey.publicJwk,
              alg: "EdDSA",
              notBefore: null,
              expiresAt: null,
            },
          ],
          passports: [],
        },
      ],
      threatDelta: {
        sequence: "10",
        revokedKeyLocators: [],
        sanctionedPrincipals: [
          {
            anchorId: "anc_banned_scraper_1",
            action: "BLOCK",
            abuseScore: 100,
            expiresAt: null,
          },
        ],
        revokedMandateIds: [],
      },
    });

    const signedBundle = await signTestBundle(bundle, bundleKey);
    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_audit",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      syncMode: "request",
      fetch: vi.fn(async () => new Response(null, { status: 304 })),
    });

    try {
      const regularPassportJwt = await mintJwt({
        key: sharedIssuerKey,
        alg: "EdDSA",
        typ: "agent-passport+jwt",
        claims: {
          iss: "https://control.agentbouncer.test",
          sub: "normal-agent",
          aud: "bank.test",
          passport_scheme: "agentbouncer_passport",
          score: 90,
          cnf: { jkt: computeJwkThumbprintSync(agentKey.publicJwk) },
        },
      });

      const confusionRes = await bouncer.verify({
        action: "tools/call",
        tool: "wire_funds",
        request: buildCustomSignedRequest({
          url: "https://bank.test/mcp",
          bodyText: "{}",
          signatureAgent: "https://normal.agent.test",
          privateJwk: agentKey.privateJwk,
          kid: agentKey.publicJwk.kid,
          extraHeaders: { "agent-intent-mandate": regularPassportJwt },
        }),
      });
      expect(confusionRes.allowed).toBe(false);
      expect(confusionRes.reason).toBe("token_type_confusion_rejected");

      const bannedStatelessKey = generateEd25519JwkPair("banned-lt-k1");
      const bannedPassportJwt = await mintJwt({
        key: sharedIssuerKey,
        alg: "EdDSA",
        typ: "agent-passport+jwt",
        claims: {
          iss: "https://control.agentbouncer.test",
          sub: "provider:banned-scraper",
          aud: "*",
          passport_scheme: "agentbouncer_passport",
          sig_agent: "https://banned.scraper.test",
          anchor_id: "anc_banned_scraper_1",
          cnf: {
            jkt: computeJwkThumbprintSync(bannedStatelessKey.publicJwk),
            jwk: bannedStatelessKey.publicJwk,
          },
        },
      });

      const bannedOnPublicTool = await bouncer.verify({
        action: "tools/call",
        tool: "search_catalog",
        request: buildCustomSignedRequest({
          url: "https://bank.test/mcp",
          bodyText: "{}",
          signatureAgent: "https://banned.scraper.test",
          privateJwk: bannedStatelessKey.privateJwk,
          kid: bannedStatelessKey.publicJwk.kid,
          extraHeaders: { "agent-passport": bannedPassportJwt },
        }),
      });
      expect(bannedOnPublicTool.allowed).toBe(false);
      expect(bannedOnPublicTool.reason).toBe("provider_blocked");

      const whitewashPassportJwt = await mintJwt({
        key: sharedIssuerKey,
        alg: "EdDSA",
        typ: "agent-passport+jwt",
        claims: {
          iss: "https://control.agentbouncer.test",
          sub: "abusive-agent",
          aud: "*",
          passport_scheme: "agentbouncer_passport",
          score: 92,
          cnf: { jkt: computeJwkThumbprintSync(abusiveAgentKey.publicJwk) },
        },
      });

      const whitewashAttempt = await bouncer.verify({
        action: "tools/call",
        tool: "reserve_inventory",
        request: buildCustomSignedRequest({
          url: "https://bank.test/mcp",
          bodyText: "{}",
          signatureAgent: "https://abusive.agent.test",
          privateJwk: abusiveAgentKey.privateJwk,
          kid: abusiveAgentKey.publicJwk.kid,
          extraHeaders: { "agent-passport": whitewashPassportJwt },
        }),
      });
      expect(whitewashAttempt.allowed).toBe(false);
      expect(whitewashAttempt.provider?.tier).toBe("TIER_3");
    } finally {
      await bouncer.close();
    }
  });
});