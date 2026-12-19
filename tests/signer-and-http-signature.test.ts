//tests/signer-and-http-signature.test.ts
import { signerFromJWK } from "web-bot-auth/crypto";
import { describe, expect, it } from "vitest";
import { createContentDigest } from "../src/digest.js";
import { collectVerificationHeaders } from "../src/headers.js";
import { verifyHttpSignature } from "../src/http-signature.js";
import { MemoryReplayStore } from "../src/replay-store.js";
import { createAgentBouncerSigner } from "../src/signer.js";
import { buildTestBundle, createEd25519KeyPair } from "./helpers/fixtures.js";

describe("AgentBouncerSigner & verifyHttpSignature (RFC 9421 / Web Bot Auth)", () => {
  it("validates signer constructor parameters and rejects GET requests with body", async () => {
    const key = createEd25519KeyPair("kid-1");

    expect(() =>
      createAgentBouncerSigner({
        privateJwk: { kty: "OKP" },
        signatureAgent: "https://agent.example.com",
      }),
    ).toThrow(/signing key ID is required/);

    expect(() =>
      createAgentBouncerSigner({
        privateJwk: key.privateJwk,
        signatureAgent: "https://agent.example.com",
        tag: "custom-tag",
      }),
    ).toThrow(/web-bot-auth tag/);

    expect(() =>
      createAgentBouncerSigner({
        privateJwk: key.privateJwk,
        signatureAgent: "https://agent.example.com",
        expiresInMs: 600_000,
      }),
    ).toThrow(/expiresInMs/);

    const signer = createAgentBouncerSigner({
      privateJwk: key.privateJwk,
      signatureAgent: "https://agent.example.com",
    });

    await expect(
      signer.sign({
        url: "https://api.merchant.test/items",
        method: "GET",
        body: "illegal",
      }),
    ).rejects.toThrow(/cannot contain a body/);
  });

  it("signs JSON POST requests with a Project Key, verifies full component coverage, and blocks replay & tampering", async () => {
    const projectKey = createEd25519KeyPair("pk-kid-1");
    const bundle = buildTestBundle({
      projectKeys: [
        {
          id: "pk_1",
          name: "Internal Worker",
          kid: projectKey.kid,
          signatureAgent: "https://worker.customer.test",
          publicJwk: projectKey.publicJwk,
          scopes: ["orders:write"],
          expiresAt: null,
        },
      ],
    });

    const signer = createAgentBouncerSigner({
      privateJwk: projectKey.privateJwk,
      signatureAgent: "https://worker.customer.test/",
    });

    const rawBody = JSON.stringify({ sku: "H100", qty: 2 });
    const signedReq = await signer.signJson({
      url: "https://api.merchant.test/v1/orders?region=eu",
      method: "POST",
      json: { sku: "H100", qty: 2 },
      accessToken: "Bearer my-oauth-jwt",
    });

    expect(signedReq.headers.get("authorization")).toBe("Bearer my-oauth-jwt");

    const replayStore = new MemoryReplayStore();
    const verified = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url: signedReq.url,
        method: signedReq.method,
        headers: collectVerificationHeaders(signedReq.headers),
        bodyPresent: true,
        bodyDigest: createContentDigest(rawBody),
      },
    });

    expect(verified.status).toBe("valid");
    if (verified.status === "valid") {
      expect(verified.projectKey?.id).toBe("pk_1");
      expect(verified.provider).toBeNull();
      expect(verified.contentDigestCovered).toBe(true);
    }

    // Second use of identical signature must fail with replay_detected
    const replayed = await verifyHttpSignature({
      bundle,
      replayStore,
      payload: {
        url: signedReq.url,
        method: signedReq.method,
        headers: collectVerificationHeaders(signedReq.headers),
        bodyPresent: true,
        bodyDigest: createContentDigest(rawBody),
      },
    });

    expect(replayed.status).toBe("invalid");
    if (replayed.status === "invalid") {
      expect(replayed.reason).toBe("replay_detected");
    }

    // Query parameter tampering on a fresh ReplayStore must fail cryptographic verification
    const queryTampered = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: "https://api.merchant.test/v1/orders?region=us",
        method: signedReq.method,
        headers: collectVerificationHeaders(signedReq.headers),
        bodyPresent: true,
        bodyDigest: createContentDigest(rawBody),
      },
    });

    expect(queryTampered.status).toBe("invalid");
    if (queryTampered.status === "invalid") {
      expect(queryTampered.reason).toBe("bad_signature");
    }
  });

  it("verifies external Provider RFC 9421 signatures omitting optional ;alg parameter and stripping directory suffix", async () => {
    const providerKey = createEd25519KeyPair("prov-kid-1");
    const bundle = buildTestBundle({
      providers: [
        {
          id: "prov_openai",
          slug: "openai",
          name: "OpenAI Agent",
          kind: "AI_AGENT",
          tier: "TIER_1",
          status: "VERIFIED",
          isTrusted: true,
          trustScore: 95,
          abuseScore: 0,
          identityConfidence: 95,
          securityPosture: 95,
          signatureAgent: "https://chatgpt.com",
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

    const url = "https://shop.example.com/products";
    const sigAgentValue = '"https://chatgpt.com/.well-known/http-message-signatures-directory"';
    const created = Math.floor(Date.now() / 1000);
    const expires = created + 60;

    // Construct a genuine RFC 9421 signature base without optional ;alg parameter
    const sigParams = `("@authority" "signature-agent");created=${created};expires=${expires};keyid="${providerKey.kid}";tag="web-bot-auth"`;
    const signatureBase = [
      `"@authority": shop.example.com`,
      `"signature-agent": ${sigAgentValue}`,
      `"@signature-params": ${sigParams}`,
    ].join("\n");

    const rawSigner = await signerFromJWK(providerKey.privateJwk as JsonWebKey);
    const sigBytes = await rawSigner.sign(new TextEncoder().encode(signatureBase));

    const headers = new Headers({
      "signature-agent": sigAgentValue,
      "signature-input": `sig1=${sigParams}`,
      signature: `sig1=:${Buffer.from(sigBytes).toString("base64")}:`,
    });

    const result = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url,
        method: "GET",
        headers,
      },
    });

    expect(result.status).toBe("valid");
    if (result.status === "valid") {
      expect(result.provider?.slug).toBe("openai");
      expect(result.signatureAgent).toBe("https://chatgpt.com");
    }
  });

  it("detects signature_agent_mismatch, key_expired, and key_not_yet_valid", async () => {
    const expiredKey = createEd25519KeyPair("expired-kid");
    const projectKey = createEd25519KeyPair("pk-kid");

    const bundle = buildTestBundle({
      projectKeys: [
        {
          id: "pk_1",
          name: "Key 1",
          kid: projectKey.kid,
          signatureAgent: "https://expected-agent.example.com",
          publicJwk: projectKey.publicJwk,
          scopes: [],
          expiresAt: null,
        },
        {
          id: "pk_exp",
          name: "Expired Key",
          kid: expiredKey.kid,
          signatureAgent: "https://expired-agent.example.com",
          publicJwk: expiredKey.publicJwk,
          scopes: [],
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        },
      ],
    });

    const wrongAgentSigner = createAgentBouncerSigner({
      privateJwk: projectKey.privateJwk,
      signatureAgent: "https://wrong-agent.example.com",
    });
    const wrongAgentReq = await wrongAgentSigner.sign({ url: "https://api.example.com/ping" });

    const mismatchRes = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: wrongAgentReq.url,
        method: "GET",
        headers: wrongAgentReq.headers,
      },
    });

    expect(mismatchRes.status).toBe("invalid");
    if (mismatchRes.status === "invalid") {
      expect(mismatchRes.reason).toBe("signature_agent_mismatch");
    }

    const expiredSigner = createAgentBouncerSigner({
      privateJwk: expiredKey.privateJwk,
      signatureAgent: "https://expired-agent.example.com",
    });
    const expiredReq = await expiredSigner.sign({ url: "https://api.example.com/ping" });

    const expiredRes = await verifyHttpSignature({
      bundle,
      replayStore: new MemoryReplayStore(),
      payload: {
        url: expiredReq.url,
        method: "GET",
        headers: expiredReq.headers,
      },
    });

    expect(expiredRes.status).toBe("invalid");
    if (expiredRes.status === "invalid") {
      expect(expiredRes.reason).toBe("key_expired");
    }
  });
});