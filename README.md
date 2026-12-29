# @agentbouncer/sdk

Official server-side JavaScript/TypeScript SDK for protecting **Model Context Protocol (MCP)** servers, **Google UCP** & **OpenAI/Stripe ACP** AI commerce storefronts, and signing outbound AI agent requests with almost **zero per-request network latency**.

[![npm version](https://img.shields.io/npm/v/@agentbouncer/sdk.svg)](https://www.npmjs.com/package/@agentbouncer/sdk)
[![CI](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml/badge.svg)](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22.12-brightgreen.svg)](https://nodejs.org)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Live MCP & UCP Readiness Scanner:** [agentbouncer.io/en/scan](https://agentbouncer.io/en/scan)
- **Python Server & Client SDK (`FastMCP / FastAPI`):** [`agentbouncer-sdk` on PyPI](https://pypi.org/project/agentbouncer-sdk/)

---

## Overview

`User-Agent` headers and static API keys are not enough when autonomous AI agents and shopping platforms call MCP servers, internal APIs, or checkout endpoints. **AgentBouncer** provides an in-process cryptographic identity, authorization, and commerce verification layer built on open standards:

- **In-Process Zero-Latency Verification (`< 0.5 ms`):** Syncs Ed25519-signed policy & key bundles (`agentbouncer-policy-bundle+jws`, 2,200+ active bot & platform keys) in the background with ETag caching, rollback protection, and offline persistence—request payloads, customer carts, and tokens never leave your server.
- **Multi-Algorithm RFC 9421 & RFC 9530:** Native `node:crypto` HTTP Message Signatures (`Ed25519`, `ES256` / ECDSA P-256 IEEE P1363, `ES384`, `RS256`, `PS256`, `PS512`), multi-signature dictionaries (`sig1` + `sig-ucp`), and streaming SHA-256 `Content-Digest` verification.
- **Native MCP Protection (`@agentbouncer/sdk/mcp`):** Parses JSON-RPC 2.0 single and batch requests, extracts `tools/call`, `prompts/get`, and `resources/read` targets, enforces tool-level V2 policies, auto-applies `Cache-Control: private, no-store` (CIS MCP Benchmark 10.1), and returns RFC 9728 `WWW-Authenticate` OAuth 2.1 step-up challenges.
- **AI Commerce Gateway (`@agentbouncer/sdk/commerce`):** First-class support for **Google Universal Commerce Protocol (`UCP 2026-08-25` & MCP Transport Beta)** (`sig-ucp`, `UCP-Agent`, `/.well-known/ucp`, `structuredContent` auto-hydration) and **OpenAI / Stripe / Meta Agentic Commerce Protocol (`ACP 2026-04-17`)** (`/.well-known/acp.json`), shared 24-hour `Idempotency-Key` protection (`409 Conflict`), outbound order webhook signers, and chargeback-proof `ab_rcpt_...` audit receipts.
- **Agent Passports & Proof-of-Human:** Verify portable PoP-bound `Agent-Passport` JWTs (`cnf.jkt`), **World AgentKit v0.2+** (CAIP-122 / EIP-191 & EIP-1271 smart wallets) & **World Agent Pass** (`auth.world.org` OIDC), A2A signed agent cards, SPIFFE / mTLS workloads, Enterprise OIDC apps, Skyfire KYA, and `x402` payment proofs.
- **Smart Rate Limiting & Tier-1 Green Corridor:** Pre-crypto IP flood protection for anonymous scrapers with a dedicated green corridor for cryptographically verified Tier-1 platforms (preventing false `429` drops on zero-retry Google UCP checkouts).

---

## Installation

Requires **Node.js >= 22.12** (ESM).

```bash
npm install @agentbouncer/sdk
```

Building on Python (`FastMCP`, `FastAPI`, `Starlette`, or `httpx`)? Install the companion Python SDK:

```bash
pip install agentbouncer-sdk
```

---

## Quick Start 1: Protect an MCP Server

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

export const POST = withMcpProtection(bouncer, async (request, { verification, operations }) => {
  // Every JSON-RPC operation in the request (including batches) passed V2 policy rules.
  console.log("Caller:", verification.provider?.slug ?? verification.agent?.type);
  console.log("Operations:", operations.map((op) => op.tool ?? op.action));

  return handleMcpTransport(request);
});
```

### Next.js on Vercel (Serverless)

Set `export const runtime = "nodejs"`, initialize the client lazily per instance with `syncMode: "request"`, and omit `snapshotStore` to verify signed JWS policy bundles purely in memory without needing a writable filesystem.

---

## Quick Start 2: AI Commerce Storefront (Google UCP & OpenAI/Stripe ACP)

Accept direct orders from **Google Search AI Mode / Gemini (`UCP`)** and **ChatGPT / Stripe (`ACP`)** on a single MCP endpoint with automatic `/.well-known/ucp` & `/.well-known/acp.json` discovery, 24-hour idempotency, `result.structuredContent` packaging, and cryptographic chargeback receipts:

```ts
import { createAgentBouncer, FilePolicySnapshotStore, generateEs256JwkPair } from "@agentbouncer/sdk";
import {
  createCommerceMcpRouter,
  signAcpOrderWebhook,
  signUcpOrderWebhook,
  withCommerceMcpProtection,
} from "@agentbouncer/sdk/commerce";

// Generate once via `generateEs256JwkPair()` or in the AgentBouncer Console (`AI Commerce` tab)
const merchantUcpJwk = JSON.parse(process.env.MERCHANT_UCP_PRIVATE_JWK!);

const bouncer = await createAgentBouncer({
  projectId: process.env.AGENTBOUNCER_PROJECT_ID!,
  apiKey: process.env.AGENTBOUNCER_API_KEY!,
  trustedBundlePublicKeys: JSON.parse(process.env.AGENTBOUNCER_BUNDLE_KEYS!),
  snapshotStore: new FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
  publicOrigin: "https://shop.example.com",
  acp: { enabled: true, bearerTokens: [process.env.ACP_BEARER_TOKEN!] },
  telemetry: true,
});

const commerceRouter = createCommerceMcpRouter({
  searchCatalog: async (args) => ({
    items: await db.products.search(String(args.query ?? "")),
  }),
  createCheckout: async (args, { receipt }) => {
    return await db.checkouts.create({ lineItems: args.line_items, receipt });
  },
  completeCheckout: async (args, { receipt }) => {
    // Store `receipt` (ab_rcpt_...) alongside the order to dispute "AI hallucinated" chargebacks
    const order = await db.orders.complete(String(args.id), args.payment, receipt);
    return { id: args.id, status: "completed", order };
  },
});

export const GET = withCommerceMcpProtection(bouncer, commerceRouter.handleRequest, {
  requireIdempotencyOnMutations: true,
  ucpDiscovery: { mcpEndpoint: "https://shop.example.com/mcp", publicKeys: [merchantUcpJwk] },
  acpDiscovery: { mcpEndpoint: "https://shop.example.com/mcp", supportedCurrencies: ["USD", "EUR"] },
});
export const POST = GET;
```

### Signing Outbound Order Lifecycle Webhooks (UCP & ACP)

```ts
// 1. Google UCP Order Lifecycle Webhook (RFC 9421 ES256 + Content-Digest + UCP-Agent)
const ucpWebhookReq = signUcpOrderWebhook({
  url: "https://shoppingdataintegration.googleapis.com/v1/orders/webhooks",
  merchantProfileUrl: "https://shop.example.com/.well-known/ucp",
  privateJwk: merchantUcpJwk,
  payload: { event_type: "order.shipped", order: { id: "ord_101", status: "shipped" } },
});
await fetch(ucpWebhookReq);

// 2. OpenAI / Stripe ACP Order Webhook (HMAC-SHA256 `Merchant-Signature: t=...,v1=...`)
const acpWebhookReq = signAcpOrderWebhook({
  url: "https://platform.example.com/acp/webhooks/orders",
  webhookSecret: process.env.ACP_WEBHOOK_SECRET!,
  payload: { type: "order_update", data: { id: "ord_101", status: "fulfilled" } },
});
await fetch(acpWebhookReq);
```

---

## Protecting Standard HTTP / API Routes

Use `bouncer.verify()` for full control over the decision object, or `bouncer.require()` to throw `AgentBouncerDeniedError` when `allowed === false`:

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

Use `createAgentBouncerSigner` (`Ed25519`, `ES256`, `ES384`, `PS512`, `PS256`, or `RS256`) to sign outbound HTTP, Web Bot Auth, or UCP requests:

```ts
import { createAgentBouncerSigner } from "@agentbouncer/sdk";

const signer = createAgentBouncerSigner({
  privateJwk: JSON.parse(process.env.AGENT_PRIVATE_JWK!),
  signatureAgent: "https://agent.example.com",
});

const signedRequest = await signer.signJson({
  url: "https://mcp.example.com/mcp",
  accessToken: process.env.USER_OAUTH_TOKEN, // optional Bearer token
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

## Passport Verifiers & Plugins (World AgentKit, mTLS/SPIFFE, Skyfire, `x402`)

```ts
import * as worldAgentKit from "@worldcoin/agentkit";
import {
  createAgentBouncer,
  createMtlsHeaderVerifier,
  createPaymentPassportVerifier,
  createWorldAgentKitVerifier,
  FilePolicySnapshotStore,
  MemoryReplayStore,
} from "@agentbouncer/sdk";

const bouncer = await createAgentBouncer({
  projectId: process.env.AGENTBOUNCER_PROJECT_ID!,
  apiKey: process.env.AGENTBOUNCER_API_KEY!,
  trustedBundlePublicKeys: JSON.parse(process.env.AGENTBOUNCER_BUNDLE_KEYS!),
  snapshotStore: new FilePolicySnapshotStore("./.cache/bundle.jws"),
  agentKitVerifier: createWorldAgentKitVerifier(worldAgentKit, {
    replayStore: new MemoryReplayStore(),
  }),
  passportVerifiers: [
    createMtlsHeaderVerifier({ trustedProxyConfirmed: true }),
    createPaymentPassportVerifier({
      x402Verifier: async (header) => ({ verified: true, payer: "0xabc...", network: "base" }),
    }),
  ],
});
```

---

## Reporting Agent Reputation Feedback

```ts
await bouncer.reportFeedback({
  verification: result,
  signal: "positive", // "positive" | "negative" | "abuse"
  rating: 5,
  reason: "completed_checkout_cleanly",
});
```

---

## Subpath Exports

| Import Path | Purpose |
| --- | --- |
| `@agentbouncer/sdk` | Core `AgentBouncer` client, `AgentBouncerSigner`, key generators, stores, digest helpers, and passport verifiers |
| `@agentbouncer/sdk/mcp` | `withMcpProtection`, `verifyMcpRequest`, JSON-RPC extraction, CIS `Cache-Control` hardening, and `WWW-Authenticate` builders |
| `@agentbouncer/sdk/commerce` | Google UCP & OpenAI/Stripe ACP discovery handlers, 24h `MemoryIdempotencyStore`, `createCommerceMcpRouter`, `withCommerceMcpProtection`, order webhook signers, and `CommerceAuditReceipt` |
| `@agentbouncer/sdk/contracts` | Zod schemas and TypeScript types for V2 policies and signed bundles |
| `@agentbouncer/sdk/policy` | Pure deterministic `evaluatePolicy()` engine |

## Sending telemetry before an invocation ends

With `telemetry: true`, the SDK normally sends batches on a timer. A short-lived
job or serverless function may stop before the next tick. After verification,
call `await bouncer.flushTelemetry()` to send buffered events and keep the client
available for the next request.

In a Next.js 15.1+ route handler, you can schedule this after the response
within the route's execution time limit:

```ts
import { after } from "next/server";

// Inside the route handler, after verification
after(async () => {
  try {
    await bouncer.flushTelemetry();
  } catch (error) {
    console.error("Telemetry delivery failed", error);
  }
});
```

The call does nothing if telemetry is disabled or the buffer is empty.
It waits for any current send and can send one more batch for events already
queued behind it. A delivery error rejects the call. A transient failure keeps
the batch in memory for the next attempt. Call this before `close()`.

## Graceful Shutdown

```ts
await bouncer.close();
```

---

## Development & Testing

```bash
npm ci
npm run check          # TypeScript strict typecheck (src + tests)
npm test               # Run offline test suite (Vitest)
npm run test:coverage  # Generate V8 coverage report
npm run build          # Build ESM & .d.ts into ./dist
npm run pack:check     # Inspect published npm tarball contents
```

## License

MIT © [AgentBouncer](https://agentbouncer.io)
