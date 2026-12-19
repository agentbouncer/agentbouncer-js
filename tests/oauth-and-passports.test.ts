//tests/oauth-and-passports.test.ts
import { calculateJwkThumbprint } from "jose";
import { describe, expect, it } from "vitest";
import { verifyLocalOAuthToken } from "../src/local-oauth.js";
import { verifyLocally } from "../src/local-verifier.js";
import { MemoryReplayStore } from "../src/replay-store.js";
import { createAgentBouncerSigner } from "../src/signer.js";
import { createMtlsHeaderVerifier, createPaymentPassportVerifier } from "../src/verifiers.js";
import {
  buildTestBundle,
  createEd25519KeyPair,
  createEs256KeyPair,
  mintJwt,
} from "./helpers/fixtures.js";

describe("local OAuth2 JWT verification", () => {
  it("validates access tokens, parses scopes/roles/actor claims, and detects SPIFFE & autonomous workloads", async () => {
    const oauthKey = createEs256KeyPair("oauth-kid-1");
    const bundle = buildTestBundle({
      oauthIssuers: [
        {
          issuer: "https://auth.customer.test",
          audience: "https://mcp.customer.test",
          algorithms: ["ES256"],
          tokenType: "at+jwt",
          requiredScopes: ["mcp:connect"],
          jwks: { keys: [oauthKey.publicJwk as never] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
    });

    const delegatedJwt = await mintJwt({
      key: oauthKey,
      typ: "application/at+jwt",
      claims: {
        iss: "https://auth.customer.test",
        aud: "https://mcp.customer.test",
        sub: "user_42",
        client_id: "claude-desktop",
        scope: "mcp:connect tools:read",
        roles: ["editor"],
        act: { sub: "agent:claude", client_id: "claude-desktop" },
      },
    });

    const res = await verifyLocalOAuthToken(bundle, delegatedJwt);
    expect(res.status).toBe("valid");
    expect(res.authenticated).toBe(true);
    expect(res.sub).toBe("user_42");
    expect(res.scopes).toEqual(expect.arrayContaining(["mcp:connect", "tools:read", "role:editor"]));
    expect(res.actor).toEqual({ sub: "agent:claude", clientId: "claude-desktop" });

    const spiffeJwt = await mintJwt({
      key: oauthKey,
      claims: {
        iss: "https://auth.customer.test",
        aud: "https://mcp.customer.test",
        sub: "spiffe://prod.cluster/ns/agents/sa/researcher",
        scope: "mcp:connect",
      },
    });
    const spiffeRes = await verifyLocalOAuthToken(bundle, spiffeJwt);
    expect(spiffeRes.workloadType).toBe("spiffe");

    const wrongTypJwt = await mintJwt({
      key: oauthKey,
      typ: "id_token+jwt",
      claims: {
        iss: "https://auth.customer.test",
        aud: "https://mcp.customer.test",
        sub: "user_42",
        scope: "mcp:connect",
      },
    });
    expect((await verifyLocalOAuthToken(bundle, wrongTypJwt)).status).toBe("invalid");
  });
});

describe("Proof-of-Possession Passports, Tier upgrades, mTLS, Skyfire, x402, and World AgentKit", () => {
  it("upgrades a TIER_3 provider to TIER_2 with a PoP-bound Portable Passport and blocks stolen passport replay", async () => {
    const providerKey = createEd25519KeyPair("t3-kid");
    const passportIssuerKey = createEs25519OrEs256PassportKey();

    function createEs25519OrEs256PassportKey() {
      return createEs256KeyPair("pp-issuer-kid");
    }

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "require-tier2-and-passport",
              name: "Require Tier 2 with AgentBouncer Passport",
              effect: "ALLOW",
              actions: ["*"],
              tools: ["*"],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
              requiredPassports: ["agentbouncer_passport"],
            },
          ],
        },
      },
      passportIssuers: [
        {
          issuer: "https://passport.agentbouncer.test",
          schemes: ["agentbouncer_passport"],
          algorithms: ["ES256"],
          jwks: { keys: [passportIssuerKey.publicJwk as never] },
          keysValidUntil: new Date(Date.now() + 3_600_000).toISOString(),
        },
      ],
      providers: [
        {
          id: "prov_startup",
          slug: "startup-agent",
          name: "Startup Agent",
          kind: "AI_AGENT",
          tier: "TIER_3",
          status: "ACTIVE",
          isTrusted: false,
          trustScore: 55,
          abuseScore: 0,
          identityConfidence: 50,
          securityPosture: 60,
          signatureAgent: "https://agent.startup.test",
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

    const jkt = await calculateJwkThumbprint(providerKey.publicJwk, "sha256");
    const popPassportJwt = await mintJwt({
      key: passportIssuerKey,
      claims: {
        iss: "https://passport.agentbouncer.test",
        sub: "startup-agent",
        aud: "api.merchant.test",
        passport_scheme: "agentbouncer_passport",
        human_id: "human_sponsor_1",
        score: 88,
        cnf: { jkt },
      },
    });

    const signer = createAgentBouncerSigner({
      privateJwk: providerKey.privateJwk,
      signatureAgent: "https://agent.startup.test",
    });

    const signedReq = await signer.sign({
      url: "https://api.merchant.test/v1/search",
      headers: { "agent-passport": popPassportJwt },
    });

    const verified = await verifyLocally({
      bundle,
      snapshotFresh: true,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: signedReq.url,
        method: signedReq.method,
        headers: signedReq.headers,
      },
    });

    expect(verified.allowed).toBe(true);
    expect(verified.provider?.tier).toBe("TIER_2");
    expect(verified.provider?.trusted).toBe(true);
    expect(verified.provider?.trustScore).toBe(88);

    // Stolen PoP passport sent WITHOUT matching HTTP Message Signature key must be rejected!
    const stolenAttempt = await verifyLocally({
      bundle,
      snapshotFresh: true,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: "https://api.merchant.test/v1/search",
        method: "GET",
        headers: { "agent-passport": popPassportJwt },
      },
    });

    expect(stolenAttempt.allowed).toBe(false);
    expect(stolenAttempt.reason).toBe("invalid_passport_agentbouncer_passport");
  });

  it("verifies mTLS SPIFFE headers, Skyfire KYA tokens, x402 payment proofs, and World AgentKit", async () => {
    const skyfireKey = createEs256KeyPair("skyfire-kid");
    const skyfireJwt = await mintJwt({
      key: skyfireKey,
      claims: {
        iss: "https://api.skyfire.xyz",
        sub: "buyer-agent-7",
        hid: "human-99",
      },
    });

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "allow-paid-spiffe",
              name: "Allow paid SPIFFE agent",
              effect: "ALLOW",
              actions: ["*"],
              tools: ["*"],
              credential: "signature",
              requiredPassports: ["spiffe", "skyfire_kya", "x402", "world_agentkit"],
            },
          ],
        },
      },
    });

    const agentKitHeader = Buffer.from(
      JSON.stringify({
        address: "0x1234567890abcdef",
        chainId: 480,
        domain: "api.merchant.test",
        expirationTime: new Date(Date.now() + 60_000).toISOString(),
      }),
    ).toString("base64url");

    const result = await verifyLocally({
      bundle,
      snapshotFresh: true,
      replayStore: new MemoryReplayStore(),
      agentKitVerifier: async () => ({
        verified: true,
        walletAddress: "0x1234567890abcdef",
        chainId: "480",
        humanId: "world-human-1",
      }),
      passportVerifiers: [
        createMtlsHeaderVerifier({ trustedProxyConfirmed: true }),
        createPaymentPassportVerifier({
          skyfireIssuer: {
            issuer: "https://api.skyfire.xyz",
            jwks: { keys: [skyfireKey.publicJwk] },
          },
          x402Verifier: async (raw) => ({
            verified: raw === "valid-x402-proof",
            payer: "0xpayer",
            network: "base",
          }),
        }),
      ],
      payload: {
        url: "https://api.merchant.test/v1/paid-data",
        method: "GET",
        headers: {
          "x-client-cert-verified": "SUCCESS",
          "x-forwarded-client-cert": 'By=spiffe://mesh/proxy;URI="spiffe://prod/ns/ai/sa/crawler"',
          "skyfire-pay-id": skyfireJwt,
          "payment-signature": "valid-x402-proof",
          agentkit: agentKitHeader,
        },
      },
    });

    expect(result.allowed).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.passports?.map((p) => `${p.scheme}:${p.status}`)).toEqual(
      expect.arrayContaining([
        "world_agentkit:verified",
        "spiffe:verified",
        "skyfire_kya:verified",
        "x402:verified",
      ]),
    );
  });
});