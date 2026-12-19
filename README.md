# @agentbouncer/sdk

Official server-side JavaScript/TypeScript SDK for signing and verifying AI agent and **Model Context Protocol (MCP)** requests with almost **zero per-request network latency**.

[![npm version](https://img.shields.io/npm/v/@agentbouncer/sdk.svg)](https://www.npmjs.com/package/@agentbouncer/sdk)
[![CI](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml/badge.svg)](https://github.com/agentbouncer/agentbouncer-js/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22.12-brightgreen.svg)](https://nodejs.org)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Python Signer SDK:** [`agentbouncer-signer` on PyPI](https://pypi.org/project/agentbouncer-signer/)

---

## Overview

`User-Agent` headers and static API keys are not enough when autonomous AI agents call MCP servers, internal APIs, or paid endpoints. **AgentBouncer** provides a cryptographic identity, attestation, and authorization layer built on open standards:

- **In-Process Zero-Latency Verification:** The SDK syncs Ed25519-signed policy & key bundles (`agentbouncer-policy-bundle+jws`) from the Control Plane in the background (with ETag caching, rollback protection, and offline snapshot persistence) and evaluates every request locally in memory.
- **Open Standards First:** Built on **RFC 9421** HTTP Message Signatures (`web-bot-auth`), **RFC 9530** `Content-Digest` body integrity, OAuth 2.1 / OIDC JWTs, and **RFC 8693** (`act`) delegation.
- **Native MCP Protection (`@agentbouncer/sdk/mcp`):** Parses JSON-RPC 2.0 single and batch requests, extracts `tools/call`, `prompts/get`, and `resources/read` targets, enforces tool-level V2 policies, and returns spec-compliant JSON-RPC errors with HTTP `401 WWW-Authenticate` OAuth step-up challenges.
- **Agent Passports & Attestations:** Verify portable `Agent-Passport` JWTs (with `cnf.jkt` Proof-of-Possession binding), A2A signed agent cards, World AgentKit human-backed wallets, SPIFFE / mTLS workloads, Enterprise OIDC apps, Skyfire KYA, and `x402` payment proofs.
- **Pre-Crypto DDoS & IP Rate Limiting:** Separate rate-limit buckets for anonymous vs. cryptographically verified callers, instant IP blocklist enforcement, and automatic abuse reporting before reading request bodies.
- **Reputation Feedback & Batched Telemetry:** Asynchronous, non-blocking verification rollups and a `reportFeedback()` API to adjust agent trust scores based on real outcomes.

---

## Installation

Requires **Node.js >= 22.12** (ESM).

```bash
npm install @agentbouncer/sdk
```

Need to sign outbound requests from a Python agent or MCP client? Install the companion Python package:

```bash
pip install "agentbouncer-signer[httpx]"
```

---

## Quick Start: Protect an MCP Server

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

When a rule requires user authorization or additional scopes, `withMcpProtection` automatically responds with `401` or `403`, a structured JSON-RPC error, and a `WWW-Authenticate: Bearer resource_metadata="...", scope="..."` header so MCP clients can perform OAuth step-up seamlessly.

### Next.js on Vercel

Use the same `@agentbouncer/sdk` package with your existing Next.js App Router MCP route. Set the route runtime to `nodejs` and initialize the SDK on first use, reusing the client within each instance. Set `syncMode: "request"` and omit `snapshotStore`.

The SDK still downloads and verifies the signed policy bundle (JWS); it keeps the bundle in memory instead of writing a `.jws` file. No separate server or writable policy directory is required.

For the full setup, see the **Vercel** guide in the AgentBouncer documentation.

---

## Protecting Standard HTTP / API Routes

Use `bouncer.verify()` when you want full control over the decision object, or `bouncer.require()` to throw an `AgentBouncerDeniedError` when `allowed === false`:

```ts
import { AgentBouncerDeniedError, isOAuthRequired, getRequiredOAuthScopes } from "@agentbouncer/sdk";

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

  // In MONITOR_ONLY mode, allowed is true while policy.wouldBlockReason logs shadow hits
  return Response.json({ ok: true, provider: result.provider?.slug ?? null });
}
```

> **Fail-Closed Startup vs. Runtime 503:** `createAgentBouncer()` validates or downloads an initial bundle before resolving. If no valid cached snapshot exists and the Control Plane is unreachable at startup, `createAgentBouncer()` throws immediately (fail-closed). Once running, if a snapshot later expires while offline, `withMcpProtection` returns `HTTP 503` (`policy_snapshot_unavailable`).
>
> **Audit & Correlation Receipts:** Every verification result exposes `verifiedAt`, `agent.keyid`, `request.contentDigest`, `request.contentDigestCovered`, and `snapshot.bundleSha256`. Call `bouncer.getPolicyBundleSnapshot()` to read the active signed JWS from memory for server-side audit storage.

---

## Signing Outbound Agent Requests

### TypeScript / Node.js

Use `createAgentBouncerSigner` to sign outbound HTTP or MCP requests with RFC 9421 (`Signature`, `Signature-Input`, `Signature-Agent`) and automatic SHA-256 `Content-Digest`:

```ts
import { createAgentBouncerSigner } from "@agentbouncer/sdk";

const signer = createAgentBouncerSigner({
  privateJwk: JSON.parse(process.env.AGENT_PRIVATE_JWK!),
  signatureAgent: "https://agent.example.com",
});

const signedRequest = await signer.signJson({
  url: "https://mcp.example.com/mcp",
  method: "POST",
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

### Python (`agentbouncer-signer`)

```python
import httpx
from agentbouncer_signer import create_agent_bouncer_signer

signer = create_agent_bouncer_signer(
    private_jwk=PRIVATE_JWK,
    signature_agent="https://agent.example.com",
)

with httpx.Client(auth=signer.httpx_auth()) as client:
    res = client.post(
        "https://mcp.example.com/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_docs"}},
    )
```

---

## Passport Verifiers & Plugins

Extend runtime verification with built-in helpers for mTLS/SPIFFE proxies, Skyfire KYA, `x402` payments, or World AgentKit:

```ts
import {
  createAgentBouncer,
  createMtlsHeaderVerifier,
  createPaymentPassportVerifier,
  FilePolicySnapshotStore,
} from "@agentbouncer/sdk";

const bouncer = await createAgentBouncer({
  projectId: process.env.AGENTBOUNCER_PROJECT_ID!,
  apiKey: process.env.AGENTBOUNCER_API_KEY!,
  trustedBundlePublicKeys: JSON.parse(process.env.AGENTBOUNCER_BUNDLE_KEYS!),
  snapshotStore: new FilePolicySnapshotStore("./.cache/bundle.jws"),
  passportVerifiers: [
    createMtlsHeaderVerifier({ trustedProxyConfirmed: true }),
    createPaymentPassportVerifier({
      x402Verifier: async (header, ctx) => ({ verified: true, payer: "0xabc...", network: "base" }),
    }),
  ],
});
```

---

## Reporting Agent Reputation Feedback

Feed real execution quality or abuse signals back into AgentBouncer:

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
| `@agentbouncer/sdk` | Core `AgentBouncer` client, `AgentBouncerSigner`, stores, digest helpers, and passport verifiers |
| `@agentbouncer/sdk/mcp` | `withMcpProtection`, `verifyMcpRequest`, JSON-RPC extraction, and `WWW-Authenticate` builders |
| `@agentbouncer/sdk/contracts` | Zod schemas and TypeScript types for V2 policies and signed bundles |
| `@agentbouncer/sdk/policy` | Pure deterministic `evaluatePolicy()` engine |

## Graceful Shutdown

Flush pending telemetry rollups and stop background bundle polling on process exit:

```ts
await bouncer.close();
```

---

## Development & Testing

The repository includes a self-contained test suite covering V2 policy evaluation, Ed25519 JWS policy bundle verification & rollback protection, RFC 9421 / `web-bot-auth` signing & replay detection, RFC 9530 `Content-Digest` streaming checks, OAuth 2.1 / Proof-of-Possession passports, pre-crypto DDoS rate limiting, and MCP JSON-RPC single/batch guards.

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