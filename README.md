# @agentbouncer/sdk

Official server-side JavaScript/TypeScript SDK for protecting **Model Context Protocol (MCP)** servers, **Google UCP** & **OpenAI/Stripe ACP** AI commerce storefronts, enforcing **1-Click Passkey (FIDO2 / WebAuthn) Step-Up**, and signing outbound AI agent requests with sub-millisecond in-memory verification.

[![npm version](https://img.shields.io/npm/v/@agentbouncer/sdk.svg)](https://www.npmjs.com/package/@agentbouncer/sdk)
[![CI](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml/badge.svg)](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22.12-brightgreen.svg)](https://nodejs.org)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Developer Documentation:** [agentbouncer.io/en/docs](https://agentbouncer.io/en/docs)
- **Official Remote MCP Server (31 tools):** `https://mcp.agentbouncer.io/mcp`
- **Python Server & Client SDK (`FastMCP / FastAPI`):** [`agentbouncer-sdk` on PyPI](https://pypi.org/project/agentbouncer-sdk/)

---

## What's New in v1.3.0

- **O(1) Compiled Bundle Index (`< 0.15 ms`):** Precompiled in-memory lookup index (`CompiledBundleIndex`) for signature locators, policy rules, and active threat sanctions.
- **3-Layer Identity Model (`verification.identityLayers`):** Separates `runner` (calling AI platform or local MCP client) x `principal` (persistent cryptographic anchor `anc_...` + `SybilResistanceLevel`) x `intentMandate` (scoped single-use mandate locked to `RFC 8785 JCS SHA-256` tool arguments).
- **1-Click Passkey Step-Up (`enablePasskeyStepUp: true`):** Automatically pauses high-risk MCP `tools/call` operations on rules with `requireIntentMandate: true` / `minPrincipalSybilResistance: "HIGH"`, returns a FIDO2 WebAuthn approval link (`Touch ID / Face ID / Windows Hello / PIN`), and transparently completes the retried call once approved.
- **Signed Audit Receipts v2 (`agentbouncer-receipt+jws`):** Detached/compact JWS receipts binding canonicalized `RFC 8785 JCS` arguments, caller cryptographic proof, and principal anchor (`createAuditReceiptV2`, `verifyAuditReceiptOffline`) for dispute and chargeback evidence (Visa CE 3.0).
- **Collective Immunity & Threat Delta:** Fast 15-second background polling of revoked keys, sanctioned principal anchors, and revoked mandates (`ThreatDeltaPayload`), plus `bouncer.reportThreatSignal()` for reporting prompt injections, replay attacks, and mandate tampering.
- **Expanded Protocol Support & Serverless Telemetry:** Stateless `cnf.jwk` portable passports, Visa TAP (`agent-browser-auth`, `agent-payer-auth`), Mastercard Agent Pay (`agent-pay-auth`), and `await bouncer.flushTelemetry()` for serverless runtimes.

---

## Installation

Requires **Node.js >= 22.12** (ESM).

```bash
npm install @agentbouncer/sdk
```

Building on Python (`FastMCP`, `FastAPI`, `Starlette`, or `httpx`)?

```bash
pip install agentbouncer-sdk
```

---

## Quick Start 1: Protect an MCP Server (+ Optional 1-Click Passkey Step-Up)

Initialize a singleton `AgentBouncer` instance at startup and wrap your Web Fetch `Request -> Response` MCP endpoint with `withMcpProtection`:

```ts
import { createAgentBouncer, FilePolicySnapshotStore } from "@agentbouncer/sdk";
import { withMcpProtection } from "@agentbouncer/sdk/mcp";

export const bouncer = await createAgentBouncer({
  projectId: process.env.AGENTBOUNCER_PROJECT_ID!,
  apiKey: process.env.AGENTBOUNCER_API_KEY!,
  trustedBundlePublicKeys: JSON.parse(process.env.AGENTBOUNCER_BUNDLE_KEYS!),
  snapshotStore: new FilePolicySnapshotStore("./.cache/agentbouncer-bundle.jws"),
  publicOrigin: "https://mcp.example.com",
  telemetry: true,
});

export const POST = withMcpProtection(
  bouncer,
  async (request, { verification, operations }) => {
    console.log("Runner:", verification.identityLayers?.runner.slug);
    console.log("Principal Anchor:", verification.identityLayers?.principal.anchorId);
    console.log("Operations:", operations.map((op) => op.tool ?? op.action));

    return handleMcpTransport(request);
  },
  {
    enablePasskeyStepUp: true,
  },
);
```

### Next.js on Vercel (Serverless)

Set `export const runtime = "nodejs"`, initialize the client lazily per instance with `syncMode: "request"`, and omit `snapshotStore` to verify signed JWS policy bundles purely in memory without needing a writable filesystem.

---

## Quick Start 2: AI Commerce Storefront (Google UCP, OpenAI/Stripe ACP & Passkey Checkout)

Accept orders from **Google Search AI Mode / Gemini (`UCP`)**, **ChatGPT / Stripe (`ACP`)**, and **Cursor / Claude Desktop** on a single MCP endpoint with automatic `/.well-known/ucp` & `/.well-known/acp.json` discovery, 24-hour idempotency, 1-Click Passkey human checkout confirmation, and signed `ab_rcpt_...` JWS receipts:

```ts
import { createAgentBouncer, FilePolicySnapshotStore } from "@agentbouncer/sdk";
import {
  createCommerceMcpRouter,
  withCommerceMcpProtection,
} from "@agentbouncer/sdk/commerce";

const merchantUcpJwk = JSON.parse(process.env.MERCHANT_UCP_PRIVATE_JWK!);

const bouncer = await createAgentBouncer({
  projectId: process.env.AGENTBOUNCER_PROJECT_ID!,
  apiKey: process.env.AGENTBOUNCER_API_KEY!,
  trustedBundlePublicKeys: JSON.parse(process.env.AGENTBOUNCER_BUNDLE_KEYS!),
  snapshotStore: new FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
  publicOrigin: "https://shop.example.com",
  receiptSigningJwk: merchantUcpJwk,
  acp: { enabled: true, bearerTokens: [process.env.ACP_BEARER_TOKEN!] },
  telemetry: true,
});

const commerceRouter = createCommerceMcpRouter(
  {
    searchCatalog: async (args) => ({
      items: await db.products.search(String(args.query ?? "")),
    }),
    createCheckout: async (args, { receipt }) => {
      return await db.checkouts.create({ lineItems: args.line_items, receipt });
    },
    completeCheckout: async (args, { receipt }) => {
      const order = await db.orders.complete(String(args.id), args.payment, receipt);
      return { id: args.id, status: "completed", order, receiptId: receipt.receiptId };
    },
  },
  {
    merchantOrigin: "https://shop.example.com",
    receiptSigningJwk: merchantUcpJwk,
  },
);

export const GET = withCommerceMcpProtection(bouncer, commerceRouter.handleRequest, {
  enablePasskeyStepUp: true,
  requireIdempotencyOnMutations: true,
  ucpDiscovery: { mcpEndpoint: "https://shop.example.com/mcp", publicKeys: [merchantUcpJwk] },
  acpDiscovery: { mcpEndpoint: "https://shop.example.com/mcp", supportedCurrencies: ["USD", "EUR"] },
});
export const POST = GET;
export const DELETE = GET;
```

### Offline Verification of Audit Receipts (`AuditReceipt v2`)

```ts
import { verifyAuditReceiptOffline } from "@agentbouncer/sdk";

const check = verifyAuditReceiptOffline({
  receiptJws: savedOrder.receiptJws,
  publicJwk: merchantPublicJwk,
  expectedArguments: { id: "chk_101", amount: 14900 },
});
// check.valid === true && check.argumentsMatched === true
```

### Signing Outbound Order Lifecycle Webhooks (UCP & ACP)

```ts
import { signAcpOrderWebhook, signUcpOrderWebhook } from "@agentbouncer/sdk/commerce";

const ucpWebhookReq = signUcpOrderWebhook({
  url: "https://shoppingdataintegration.googleapis.com/v1/orders/webhooks",
  merchantProfileUrl: "https://shop.example.com/.well-known/ucp",
  privateJwk: merchantUcpJwk,
  payload: { event_type: "order.shipped", order: { id: "ord_101", status: "shipped" } },
});
await fetch(ucpWebhookReq);

const acpWebhookReq = signAcpOrderWebhook({
  url: "https://platform.example.com/acp/webhooks/orders",
  webhookSecret: process.env.ACP_WEBHOOK_SECRET!,
  payload: { type: "order_update", data: { id: "ord_101", status: "fulfilled" } },
});
await fetch(acpWebhookReq);
```

---

## Protecting Standard HTTP / API Routes

```ts
import { isOAuthRequired, getRequiredOAuthScopes } from "@agentbouncer/sdk";

export async function POST(request: Request): Promise<Response> {
  const result = await bouncer.verify({
    request,
    action: "orders.create",
    tool: "create_order",
  });

  if (!result.allowed) {
    if (isOAuthRequired(result)) {
      const scopes = getRequiredOAuthScopes(result).join(" ");
      return new Response("OAuth token required", {
        status: 401,
        headers: { "WWW-Authenticate": `Bearer scope="${scopes}"` },
      });
    }

    return Response.json(
      { error: result.reason, decisionId: result.decisionId },
      { status: result.reason === "rate_limit_exceeded" ? 429 : 403 },
    );
  }

  return Response.json({ ok: true, provider: result.provider?.slug ?? null });
}
```

---

## Signing Outbound Agent Requests

```ts
import { createAgentBouncerSigner } from "@agentbouncer/sdk";

const signer = createAgentBouncerSigner({
  privateJwk: JSON.parse(process.env.AGENT_PRIVATE_JWK!),
  signatureAgent: "https://agent.example.com",
});

const signedRequest = await signer.signJson({
  url: "https://mcp.example.com/mcp",
  method: "POST",
  accessToken: process.env.USER_OAUTH_TOKEN,
  json: {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "search_docs", arguments: { query: "RFC 9421" } },
  },
});

const response = await fetch(signedRequest);
```

---

## Threat Signals & Reputation Feedback

```ts
await bouncer.reportThreatSignal({
  category: "prompt_injection",
  severity: "high",
  verification: result,
  tool: "execute_sql",
  reason: "drop_table_payload_detected",
});

await bouncer.reportFeedback({
  verification: result,
  signal: "positive",
  rating: 5,
  reason: "completed_checkout_cleanly",
});
```

---

## Sending Telemetry Before a Serverless Invocation Ends

With `telemetry: true`, the SDK batches events on a timer. In serverless functions, call `await bouncer.flushTelemetry()` before the invocation terminates:

```ts
import { after } from "next/server";

after(async () => {
  try {
    await bouncer.flushTelemetry();
  } catch (error) {
    console.error("Telemetry delivery failed", error);
  }
});
```

---

## Subpath Exports

| Import Path | Purpose |
| --- | --- |
| `@agentbouncer/sdk` | Core `AgentBouncer` client, `AgentBouncerSigner`, `CompiledBundleIndex`, 3-layer identity & `AuditReceipt v2` helpers, key generators, stores, and passport verifiers |
| `@agentbouncer/sdk/mcp` | `withMcpProtection`, `verifyMcpRequest`, 1-Click Passkey Step-Up interceptor, JSON-RPC extraction, and RFC 9728 `WWW-Authenticate` builders |
| `@agentbouncer/sdk/commerce` | Google UCP & OpenAI/Stripe ACP discovery handlers, 24h `MemoryIdempotencyStore`, `createCommerceMcpRouter`, `withCommerceMcpProtection`, webhook signers, and `CommerceAuditReceipt` |
| `@agentbouncer/sdk/contracts` | Zod v4 schemas and TypeScript types for V2 policies, signed bundles, and `ThreatDeltaPayload` |
| `@agentbouncer/sdk/policy` | Pure deterministic `evaluatePolicy()` engine |

---

## Development & Testing

```bash
npm ci
npm run check
npm test
npm run build
npm run pack:check
```

## License

MIT © [AgentBouncer](https://agentbouncer.io)