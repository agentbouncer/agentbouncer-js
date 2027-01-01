//SDK/tests/passkey-step-up-flow.test.ts
import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  computeJcsArgumentsSha256,
  createAgentBouncer,
  createCommerceMcpRouter,
  createContentDigest,
  generateEd25519JwkPair,
  withCommerceMcpProtection,
  type CommerceAuditReceipt,
} from "../src/index.js";
import { deriveRfc9421Components, loadPrivateJwkSigner, sfString } from "../src/jwk-crypto.js";
import { buildTestBundle, createEd25519KeyPair, mintJwt, signTestBundle } from "./helpers/fixtures.js";

function buildSignedMcpPost(params: {
  url: string;
  rpcBody: Record<string, unknown>;
  signatureAgent: string;
  privateJwk: Record<string, unknown>;
  kid: string;
  extraHeaders?: Record<string, string>;
}): Request {
  const bodyText = JSON.stringify(params.rpcBody);
  const nowSec = Math.floor(Date.now() / 1000);
  const nonce = randomUUID();
  const bodyDigest = createContentDigest(new TextEncoder().encode(bodyText));

  const headers = new Headers(params.extraHeaders);
  headers.set("content-type", "application/json");
  headers.set("signature-agent", sfString(params.signatureAgent));
  headers.set("content-digest", bodyDigest);

  const covered = ["@method", "@authority", "@path", "signature-agent", "content-digest"];
  const derived = deriveRfc9421Components(params.url, "POST");
  const sigParams =
    `(${covered.map((c) => sfString(c)).join(" ")})` +
    `;created=${nowSec};expires=${nowSec + 120};keyid=${sfString(params.kid)};alg="ed25519";tag="web-bot-auth";nonce=${sfString(nonce)}`;

  const baseLines = covered.map((c) => `${sfString(c)}: ${c.startsWith("@") ? derived[c]! : headers.get(c)!}`);
  baseLines.push(`"@signature-params": ${sigParams}`);

  const { sign } = loadPrivateJwkSigner(params.privateJwk);
  const sigB64 = Buffer.from(sign(new TextEncoder().encode(baseLines.join("\n")))).toString("base64");

  headers.set("signature-input", `sig1=${sigParams}`);
  headers.set("signature", `sig1=:${sigB64}:`);

  return new Request(params.url, {
    method: "POST",
    headers,
    body: bodyText,
  });
}

describe("1-Click Passkey Step-Up Auto-Interceptor (ChatGPT / MCP -> Biometric Link -> Auto-Resume)", () => {
  it("pauses complete_checkout with a 1-click Passkey URL, resumes seamlessly after approval, records HIGH-Sybil Passkey anchor in AuditReceipt v2, and blocks argument tampering", async () => {
    const bundleKey = createEd25519KeyPair("bnd-stepup");
    const issuerKey = createEd25519KeyPair("ab-issuer-stepup");
    const chatgptKey = generateEd25519JwkPair("chatgpt-stepup-k1");
    const merchantReceiptKey = generateEd25519JwkPair("merchant-rcpt-stepup");

    const bundle = buildTestBundle({
      project: {
        id: "proj_test_1",
        policyMode: "CUSTOM",
        policyConfig: {
          version: 2,
          defaultEffect: "DENY",
          rules: [
            {
              id: "passkey-gated-checkout",
              name: "Require human principal and intent mandate on complete_checkout",
              effect: "ALLOW",
              actions: ["tools/call"],
              tools: ["complete_checkout"],
              credential: "signature",
              providerTiers: ["TIER_1", "TIER_2"],
              minPrincipalSybilResistance: "HIGH",
              requireIntentMandate: true,
            },
          ],
        },
      },
      passportIssuers: [
        {
          issuer: "https://control.agentbouncer.test",
          schemes: ["agentbouncer_passport"],
          algorithms: ["EdDSA"],
          jwks: { keys: [issuerKey.publicJwk] },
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
              kid: chatgptKey.publicJwk.kid,
              jwk: chatgptKey.publicJwk,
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

    let seq = 0;
    const stepUpSessions = new Map<
      string,
      { status: "PENDING" | "APPROVED" | "CONSUMED"; mandateJwt: string }
    >();
    const passkeyAnchorId = "anc_fido2_hardware_passkey_007";

    const mockFetch: typeof globalThis.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/policy-bundle")) {
        return new Response(null, { status: 304 });
      }
      if (url.endsWith("/api/v1/step-up/create")) {
        seq += 1;
        const code = `stp_demo_session_000000000${seq}`;
        const reqBody = JSON.parse(String(init?.body)) as {
          tool: string;
          jcsArgumentsSha256: string;
          runnerJwkThumbprint: string;
        };
        const mandateJwt = await mintJwt({
          key: issuerKey,
          alg: "EdDSA",
          typ: "agent-intent-mandate+jwt",
          claims: {
            iss: "https://control.agentbouncer.test",
            aud: "shop.test",
            jti: `mnd_passkey_${seq}`,
            mandate_type: "verifiable_intent_v1",
            approval_method: "passkey_webauthn",
            anchor_id: passkeyAnchorId,
            cnf: { jkt: reqBody.runnerJwkThumbprint },
            constraints: {
              allowed_tools: [reqBody.tool],
              jcs_args_sha256: reqBody.jcsArgumentsSha256,
              max_amount_minor: "12000",
              currency: "USD",
            },
          },
        });
        stepUpSessions.set(code, { status: "PENDING", mandateJwt });
        return Response.json({
          ok: true,
          stepUpCode: code,
          approvalUrl: `https://agentbouncer.io/approve/${code}`,
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          expiresInSeconds: 600,
        });
      }
      const statusMatch = /\/api\/v1\/step-up\/([^/?]+)\/status/.exec(url);
      if (statusMatch?.[1]) {
        const code = decodeURIComponent(statusMatch[1]);
        const session = stepUpSessions.get(code);
        if (!session) {
          return new Response(JSON.stringify({ ok: false, error: "not_found" }), { status: 404 });
        }
        const isConsume = url.includes("consume=1");
        const curStatus = session.status;
        if (isConsume && curStatus === "APPROVED") {
          session.status = "CONSUMED";
        }
        return Response.json({
          ok: true,
          status: curStatus,
          mandateJwt: curStatus === "APPROVED" ? session.mandateJwt : null,
          mandateId: curStatus === "APPROVED" ? "mnd_passkey_1" : null,
          principalAnchorId: curStatus === "APPROVED" ? passkeyAnchorId : null,
        });
      }
      return new Response("not found", { status: 404 });
    });

    const bouncer = await createAgentBouncer({
      apiKey: "ab_live_shop",
      projectId: "proj_test_1",
      controlPlaneUrl: "https://control.agentbouncer.test",
      trustedBundlePublicKeys: { [bundleKey.kid]: bundleKey.publicJwk },
      bootstrapSignedBundle: signedBundle,
      receiptSigningJwk: merchantReceiptKey.privateJwk,
      syncMode: "request",
      fetch: mockFetch,
    });

    const receipts: CommerceAuditReceipt[] = [];
    const router = createCommerceMcpRouter(
      {
        createCheckout: async () => ({ id: "chk_1001" }),
        completeCheckout: async (_args, ctx) => {
          receipts.push(ctx.receipt);
          return { id: "chk_1001", status: "completed", receiptId: ctx.receipt.receiptId };
        },
      },
      {
        merchantOrigin: "https://shop.test",
        receiptSigningJwk: merchantReceiptKey.privateJwk,
      },
    );

    const handler = withCommerceMcpProtection(bouncer, router.handleRequest, {
      enablePasskeyStepUp: true,
      passkeyStepUp: {
        extractContext: ({ argumentsPayload }) => ({
          amountMinor: typeof argumentsPayload.amount === "number" ? argumentsPayload.amount : null,
          currency: "USD",
        }),
      },
    });

    try {
      const checkoutArgs = { id: "chk_1001", amount: 12000, shippingCity: "Helsinki" };

      const attempt1 = await handler(
        buildSignedMcpPost({
          url: "https://shop.test/mcp",
          signatureAgent: "https://chatgpt.com",
          privateJwk: chatgptKey.privateJwk,
          kid: chatgptKey.publicJwk.kid,
          rpcBody: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "complete_checkout", arguments: checkoutArgs },
          },
        }),
      );

      expect(attempt1.status).toBe(200);
      expect(attempt1.headers.get("x-agentbouncer-approval-url")).toBe(
        "https://agentbouncer.io/approve/stp_demo_session_0000000001",
      );
      const body1 = (await attempt1.json()) as {
        result: { isError: boolean; structuredContent: { status: string; approvalUrl: string } };
      };
      expect(body1.result.isError).toBe(true);
      expect(body1.result.structuredContent.status).toBe("step_up_approval_required");
      expect(receipts).toHaveLength(0);

      const firstSession = stepUpSessions.get("stp_demo_session_0000000001")!;
      firstSession.status = "APPROVED";

      const tamperedRetry = await handler(
        buildSignedMcpPost({
          url: "https://shop.test/mcp",
          signatureAgent: "https://chatgpt.com",
          privateJwk: chatgptKey.privateJwk,
          kid: chatgptKey.publicJwk.kid,
          rpcBody: {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "complete_checkout",
              arguments: { id: "chk_1001", amount: 12000, shippingCity: "EvilAddress" },
            },
          },
        }),
      );
      const tamperedJson = (await tamperedRetry.json()) as {
        result: { isError: boolean; structuredContent: { stepUpCode: string } };
      };
      expect(tamperedJson.result.isError).toBe(true);
      expect(tamperedJson.result.structuredContent.stepUpCode).toBe("stp_demo_session_0000000002");
      expect(receipts).toHaveLength(0);

      const directTamperedMandateAttack = await handler(
        buildSignedMcpPost({
          url: "https://shop.test/mcp",
          signatureAgent: "https://chatgpt.com",
          privateJwk: chatgptKey.privateJwk,
          kid: chatgptKey.publicJwk.kid,
          extraHeaders: { "agent-intent-mandate": firstSession.mandateJwt },
          rpcBody: {
            jsonrpc: "2.0",
            id: 99,
            method: "tools/call",
            params: {
              name: "complete_checkout",
              arguments: { id: "chk_1001", amount: 12000, shippingCity: "EvilAddress" },
            },
          },
        }),
      );
      expect(directTamperedMandateAttack.status).toBe(403);
      const attackErr = (await directTamperedMandateAttack.json()) as {
        error: { data: { reason: string } };
      };
      expect(attackErr.error.data.reason).toBe("arguments_digest_mismatch");

      const honestRetry = await handler(
        buildSignedMcpPost({
          url: "https://shop.test/mcp",
          signatureAgent: "https://chatgpt.com",
          privateJwk: chatgptKey.privateJwk,
          kid: chatgptKey.publicJwk.kid,
          rpcBody: {
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "complete_checkout", arguments: checkoutArgs },
          },
        }),
      );

      expect(honestRetry.status).toBe(200);
      const okJson = (await honestRetry.json()) as {
        result: { structuredContent: { status: string } };
      };
      expect(okJson.result.structuredContent.status).toBe("completed");
      expect(firstSession.status).toBe("CONSUMED");
      expect(receipts).toHaveLength(1);
      expect(receipts[0]?.v2?.principal.kind).toBe("proof_of_human");
      expect(receipts[0]?.v2?.principal.sybilResistance).toBe("HIGH");
      expect(receipts[0]?.v2?.principal.anchorId).toBe(passkeyAnchorId);
      expect(receipts[0]?.v2?.action.jcsArgumentsSha256).toBe(computeJcsArgumentsSha256(checkoutArgs));
    } finally {
      await bouncer.close();
    }
  });
});