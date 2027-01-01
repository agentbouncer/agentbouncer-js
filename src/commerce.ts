// src/commerce.ts
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import type { AgentBouncer } from "./client.js";
import { createContentDigest } from "./digest.js";
import { AgentBouncerError } from "./errors.js";
import { deriveRfc9421Components, loadPrivateJwkSigner, sfString } from "./jwk-crypto.js";
import {
  applyMcpResponseHeaders,
  verifyMcpRequest,
  type ExtractedMcpOperation,
  type VerifyMcpRequestOptions,
} from "./mcp.js";
import { readLimitedJson } from "./read-limited-json.js";
import {
  computeJcsArgumentsSha256,
  createAuditReceiptV2,
  type AgentActionAuditReceiptV2,
} from "./receipts.js";
import type { AgentBouncerVerificationResult } from "./types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function toArrayBufferBody(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export type UcpDiscoveryOptions = {
  version?: string;
  mcpEndpoint?: string;
  restEndpoint?: string;
  publicKeys: Array<Record<string, unknown>>;
  enableCatalog?: boolean;
  enableCart?: boolean;
  enableCheckout?: boolean;
  enableOrderWebhooks?: boolean;
  enableFulfillment?: boolean;
  enableDiscount?: boolean;
  paymentHandlers?: Record<string, unknown[]>;
  extraCapabilities?: Record<string, unknown[]>;
  includeLegacySigningKeys?: boolean;
};

export function buildUcpDiscoveryProfile(options: UcpDiscoveryOptions): Record<string, unknown> {
  const version = options.version ?? "2026-08-25";
  const specBase = `https://ucp.dev/${version}`;

  if (!options.mcpEndpoint && !options.restEndpoint) {
    throw new AgentBouncerError("At least one of mcpEndpoint or restEndpoint is required for UCP discovery.", {
      code: "invalid_ucp_discovery_config",
    });
  }

  const services: Array<Record<string, unknown>> = [];
  if (options.mcpEndpoint) {
    services.push({
      version,
      transport: "mcp",
      endpoint: options.mcpEndpoint,
      spec: `${specBase}/specification/overview`,
      schema: `${specBase}/services/shopping/openrpc.json`,
    });
  }
  if (options.restEndpoint) {
    services.push({
      version,
      transport: "rest",
      endpoint: options.restEndpoint,
      spec: `${specBase}/specification/overview`,
      schema: `${specBase}/services/shopping/rest.openapi.json`,
    });
  }

  const capEntry = (name: string, extra?: Record<string, unknown>) => [
    {
      version,
      spec: `${specBase}/specification/${name}`,
      schema: `${specBase}/schemas/shopping/${name}.json`,
      ...(extra ?? {}),
    },
  ];

  const capabilities: Record<string, unknown[]> = {};
  if (options.enableCheckout !== false) {
    capabilities["dev.ucp.shopping.checkout"] = capEntry("checkout");
  }
  if (options.enableCatalog !== false) {
    capabilities["dev.ucp.shopping.catalog.search"] = capEntry("catalog");
    capabilities["dev.ucp.shopping.catalog.lookup"] = capEntry("catalog");
  }
  if (options.enableCart) {
    capabilities["dev.ucp.shopping.cart"] = capEntry("cart");
  }
  if (options.enableOrderWebhooks !== false) {
    capabilities["dev.ucp.shopping.order"] = capEntry("order");
  }
  if (options.enableFulfillment) {
    capabilities["dev.ucp.shopping.fulfillment"] = capEntry("fulfillment", {
      extends: "dev.ucp.shopping.checkout",
    });
  }
  if (options.enableDiscount) {
    capabilities["dev.ucp.shopping.discount"] = capEntry("discount", {
      extends: "dev.ucp.shopping.checkout",
    });
  }

  if (options.extraCapabilities) {
    Object.assign(capabilities, options.extraCapabilities);
  }

  const sanitizedKeys = options.publicKeys.map((k) => {
    const copy = { ...k };
    delete copy.d;
    delete copy.p;
    delete copy.q;
    delete copy.dp;
    delete copy.dq;
    delete copy.qi;
    return copy;
  });

  const doc: Record<string, unknown> = {
    ucp: {
      version,
      services: {
        "dev.ucp.shopping": services,
      },
      capabilities,
      payment_handlers: options.paymentHandlers ?? {},
    },
    keys: sanitizedKeys,
  };

  if (options.includeLegacySigningKeys) {
    doc.signing_keys = sanitizedKeys;
  }

  return doc;
}

export function createUcpWellKnownHandler(options: UcpDiscoveryOptions): () => Response {
  const payload = JSON.stringify(buildUcpDiscoveryProfile(options));
  return () =>
    new Response(payload, {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=3600",
        "access-control-allow-origin": "*",
        "x-protected-by": "AgentBouncer",
      },
    });
}

export type AcpDiscoveryOptions = {
  version?: string;
  supportedVersions?: string[];
  apiBaseUrl?: string;
  mcpEndpoint?: string;
  transports?: Array<"mcp" | "rest">;
  services?: Array<"catalog" | "cart" | "checkout" | "orders">;
  supportedCurrencies?: string[];
  paymentMethods?: string[];
  documentationUrl?: string;
};

export function buildAcpDiscoveryDocument(options: AcpDiscoveryOptions): Record<string, unknown> {
  const version = options.version ?? "2026-04-17";
  const transports =
    options.transports ??
    ([
      ...(options.mcpEndpoint ? (["mcp"] as const) : []),
      ...(options.apiBaseUrl ? (["rest"] as const) : []),
    ]);

  if (transports.length === 0) {
    throw new AgentBouncerError("At least one transport (mcpEndpoint or apiBaseUrl) is required for ACP discovery.", {
      code: "invalid_acp_discovery_config",
    });
  }

  return {
    protocol: {
      name: "acp",
      version,
      supported_versions: options.supportedVersions ?? [version],
      ...(options.documentationUrl ? { documentation_url: options.documentationUrl } : {}),
    },
    ...(options.apiBaseUrl ? { api_base_url: options.apiBaseUrl } : {}),
    ...(options.mcpEndpoint ? { mcp_endpoint: options.mcpEndpoint } : {}),
    transports,
    capabilities: {
      services: options.services ?? ["catalog", "checkout", "orders"],
      supported_currencies: options.supportedCurrencies ?? ["USD"],
      ...(options.paymentMethods ? { payment_methods: options.paymentMethods } : {}),
    },
  };
}

export function createAcpWellKnownHandler(options: AcpDiscoveryOptions): () => Response {
  const payload = JSON.stringify(buildAcpDiscoveryDocument(options));
  return () =>
    new Response(payload, {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=3600",
        "access-control-allow-origin": "*",
        "x-protected-by": "AgentBouncer",
      },
    });
}

export type StoredIdempotentResponse = {
  payloadHash: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  expiresAtMs: number;
};

export interface IdempotencyStore {
  get(key: string): Promise<StoredIdempotentResponse | null>;
  set(key: string, entry: StoredIdempotentResponse): Promise<void>;
}

export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly entries = new Map<string, StoredIdempotentResponse>();

  constructor(private readonly maxEntries = 50_000) {}

  async get(key: string): Promise<StoredIdempotentResponse | null> {
    const now = Date.now();
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs <= now) {
      this.entries.delete(key);
      return null;
    }
    return entry;
  }

  async set(key: string, entry: StoredIdempotentResponse): Promise<void> {
    const now = Date.now();
    if (this.entries.size >= this.maxEntries) {
      for (const [k, v] of this.entries) {
        if (v.expiresAtMs <= now) this.entries.delete(k);
      }
      if (this.entries.size >= this.maxEntries) {
        const oldest = this.entries.keys().next().value;
        if (oldest !== undefined) this.entries.delete(oldest);
      }
    }
    this.entries.set(key, entry);
  }
}

export const MUTATING_COMMERCE_TOOLS = new Set([
  "create_checkout",
  "update_checkout",
  "complete_checkout",
  "cancel_checkout",
  "create_cart",
  "update_cart",
  "cancel_cart",
  "create_checkout_session",
  "update_checkout_session",
  "complete_checkout_session",
  "cancel_checkout_session",
]);

export const UCP_COMMERCE_TOOLS = new Set([
  "search_catalog",
  "lookup_catalog",
  "get_product",
  "create_cart",
  "get_cart",
  "update_cart",
  "cancel_cart",
  "create_checkout",
  "get_checkout",
  "update_checkout",
  "complete_checkout",
  "cancel_checkout",
]);

export function extractIdempotencyKey(
  headers: Headers,
  mcpRpcPayload?: unknown,
): string | null {
  const fromHeader = headers.get("idempotency-key")?.trim();
  if (fromHeader && fromHeader.length <= 255) {
    return fromHeader;
  }

  if (isRecord(mcpRpcPayload) && isRecord(mcpRpcPayload.params) && isRecord(mcpRpcPayload.params.arguments)) {
    const args = mcpRpcPayload.params.arguments;
    if (isRecord(args.meta) && typeof args.meta["idempotency-key"] === "string") {
      const fromMeta = args.meta["idempotency-key"].trim();
      if (fromMeta && fromMeta.length <= 255) return fromMeta;
    }
    if (typeof args.idempotency_key === "string" && args.idempotency_key.trim()) {
      return args.idempotency_key.trim().slice(0, 255);
    }
  }

  return null;
}

export function computeIdempotencyPayloadHash(scope: string, rawPayload: string | Uint8Array): string {
  return createHash("sha256").update(scope).update("\0").update(rawPayload).digest("hex");
}

export type SignUcpOrderWebhookOptions = {
  url: string;
  payload: unknown;
  privateJwk: Record<string, unknown>;
  merchantProfileUrl: string;
  keyId?: string;
  webhookId?: string;
  idempotencyKey?: string;
  tag?: string;
  expiresInSeconds?: number;
  headers?: HeadersInit;
};

export function signUcpOrderWebhook(options: SignUcpOrderWebhookOptions): Request {
  const resolvedKid =
    options.keyId?.trim() || (typeof options.privateJwk.kid === "string" ? options.privateJwk.kid.trim() : "");
  if (!resolvedKid) {
    throw new AgentBouncerError("A signing key ID (kid) is required for UCP webhooks.", {
      code: "missing_signing_key_id",
    });
  }

  const profileUrl = options.merchantProfileUrl.trim();
  if (!profileUrl.startsWith("https://")) {
    throw new AgentBouncerError("merchantProfileUrl must be an https:// URL pointing to /.well-known/ucp.", {
      code: "invalid_merchant_profile_url",
    });
  }

  const { algorithm, sign } = loadPrivateJwkSigner(options.privateJwk);
  const rawBody = JSON.stringify(options.payload);
  const bodyBytes = new TextEncoder().encode(rawBody);
  const contentDigest = createContentDigest(bodyBytes);

  const nowSec = Math.floor(Date.now() / 1000);
  const expiresSec = nowSec + Math.max(10, Math.min(options.expiresInSeconds ?? 300, 300));
  const webhookId = options.webhookId?.trim() || randomUUID();
  const idempotencyKey = options.idempotencyKey?.trim() || webhookId;
  const ucpAgentValue = `profile=${sfString(profileUrl)}`;
  const tag = options.tag?.trim() || "ucp-rest-request";

  const headers = new Headers(options.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("content-digest", contentDigest);
  headers.set("ucp-agent", ucpAgentValue);
  headers.set("idempotency-key", idempotencyKey);
  headers.set("webhook-id", webhookId);
  headers.set("webhook-timestamp", String(nowSec));

  const derived = deriveRfc9421Components(options.url, "POST");
  const hasQuery = new URL(options.url).search.length > 0;

  const covered = [
    "@method",
    "@authority",
    "@path",
    ...(hasQuery ? ["@query"] : []),
    "content-type",
    "content-digest",
    "idempotency-key",
    "ucp-agent",
    "webhook-id",
    "webhook-timestamp",
  ];

  const coveredSerialized = covered.map((c) => sfString(c)).join(" ");
  const sigParams =
    `(${coveredSerialized})` +
    `;created=${nowSec}` +
    `;expires=${expiresSec}` +
    `;keyid=${sfString(resolvedKid)}` +
    `;alg=${sfString(algorithm)}` +
    `;tag=${sfString(tag)}`;

  const baseLines = covered.map((comp) => {
    const val = comp.startsWith("@") ? derived[comp]! : headers.get(comp)!.trim();
    return `${sfString(comp)}: ${val}`;
  });
  baseLines.push(`"@signature-params": ${sigParams}`);

  const sigBytes = sign(new TextEncoder().encode(baseLines.join("\n")));
  const sigB64 = Buffer.from(sigBytes).toString("base64");

  headers.set("signature-input", `sig-ucp=${sigParams}`);
  headers.set("signature", `sig-ucp=:${sigB64}:`);

  return new Request(options.url, {
    method: "POST",
    headers,
    body: toArrayBufferBody(bodyBytes),
  });
}

export type SignAcpOrderWebhookOptions = {
  url: string;
  payload: unknown;
  webhookSecret: string;
  apiVersion?: string;
  timestampSeconds?: number;
  idempotencyKey?: string;
  requestId?: string;
  headers?: HeadersInit;
};

export function signAcpOrderWebhook(options: SignAcpOrderWebhookOptions): Request {
  if (!options.webhookSecret) {
    throw new AgentBouncerError("webhookSecret is required for ACP order webhooks.", {
      code: "missing_webhook_secret",
    });
  }

  const rawBody = JSON.stringify(options.payload);
  const bodyBytes = new TextEncoder().encode(rawBody);
  const t = options.timestampSeconds ?? Math.floor(Date.now() / 1000);
  const mac = createHmac("sha256", options.webhookSecret).update(`${t}.${rawBody}`, "utf8").digest("hex");

  const headers = new Headers(options.headers);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("api-version", options.apiVersion ?? "2026-04-17");
  headers.set("merchant-signature", `t=${t},v1=${mac}`);
  headers.set("idempotency-key", options.idempotencyKey ?? randomUUID());
  headers.set("request-id", options.requestId ?? randomUUID());

  return new Request(options.url, {
    method: "POST",
    headers,
    body: toArrayBufferBody(bodyBytes),
  });
}

export function verifyAcpWebhookSignature(params: {
  rawBody: string | Uint8Array;
  merchantSignatureHeader: string | null;
  webhookSecret: string;
  toleranceSeconds?: number;
  nowSeconds?: number;
}): boolean {
  const { rawBody, merchantSignatureHeader, webhookSecret } = params;
  if (!merchantSignatureHeader || !webhookSecret) return false;

  let timestamp: number | null = null;
  const signatures: string[] = [];

  for (const part of merchantSignatureHeader.split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (k === "t" && v && /^\d+$/.test(v)) {
      timestamp = Number(v);
    } else if (k === "v1" && v && /^[a-f0-9]{64}$/i.test(v)) {
      signatures.push(v.toLowerCase());
    }
  }

  if (timestamp === null || signatures.length === 0) return false;

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = params.toleranceSeconds ?? 300;
  if (Math.abs(nowSec - timestamp) > tolerance) return false;

  const bodyText = typeof rawBody === "string" ? rawBody : new TextDecoder("utf-8").decode(rawBody);
  const expectedHex = createHmac("sha256", webhookSecret).update(`${timestamp}.${bodyText}`, "utf8").digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");

  return signatures.some((cand) => {
    const candBuf = Buffer.from(cand, "hex");
    return candBuf.length === expectedBuf.length && timingSafeEqual(candBuf, expectedBuf);
  });
}

export type CommerceAuditReceipt = {
  receiptId: string;
  decisionId: string | null;
  verifiedAt: string;
  protocol:
    | "google_ucp"
    | "ucp"
    | "acp"
    | "visa_tap"
    | "mastercard_agent_pay"
    | "web-bot-auth"
    | "oauth"
    | "unverified";
  tool: string;
  idempotencyKey: string | null;
  argumentsSha256: string;
  contentDigest: string | null;
  contentDigestCovered: boolean;
  providerId: string | null;
  providerSlug: string | null;
  signatureAgent: string | null;
  keyid: string | null;
  tag: string | null;
  bundleId: string | null;
  bundleSha256: string | null;
  v2?: AgentActionAuditReceiptV2 | null;
  receiptJws?: string | null;
};

export function buildCommerceAuditReceipt(params: {
  verification: AgentBouncerVerificationResult;
  tool: string;
  argumentsPayload: unknown;
  idempotencyKey?: string | null;
  merchantOrigin?: string | null;
  signingPrivateJwk?: Record<string, unknown> | null;
}): CommerceAuditReceipt {
  const {
    verification,
    tool,
    argumentsPayload,
    idempotencyKey = null,
    merchantOrigin = null,
    signingPrivateJwk = null,
  } = params;
  const schemes = new Set((verification.passports ?? []).filter((p) => p.status === "verified").map((p) => p.scheme));

  const protocol: CommerceAuditReceipt["protocol"] = schemes.has("google_ucp")
    ? "google_ucp"
    : schemes.has("ucp") || verification.request?.protocol === "ucp"
      ? "ucp"
      : schemes.has("acp")
        ? "acp"
        : verification.request?.protocol === "visa_tap"
          ? "visa_tap"
          : verification.request?.protocol === "mastercard_agent_pay"
            ? "mastercard_agent_pay"
            : verification.tag === "web-bot-auth"
              ? "web-bot-auth"
              : verification.oauth?.authenticated
                ? "oauth"
                : "unverified";

  const argsHash = computeJcsArgumentsSha256(argumentsPayload);

  let v2Receipt: AgentActionAuditReceiptV2 | null = null;
  let receiptJws: string | null = null;

  if (verification.identityLayers) {
    const built = createAuditReceiptV2({
      decisionId: verification.decisionId ?? null,
      issuedAt: verification.verifiedAt,
      merchantOrigin,
      protocol,
      mcpMethod: "tools/call",
      tool,
      idempotencyKey,
      argumentsPayload,
      contentDigest: verification.request?.contentDigest ?? null,
      contentDigestCovered: verification.request?.contentDigestCovered ?? false,
      identityLayers: verification.identityLayers,
      callerSignatureInput: verification.callerProof?.signatureInput ?? null,
      callerSignatureSha256: verification.callerProof?.signatureSha256 ?? null,
      bundleId: verification.snapshot?.bundleId ?? null,
      bundleSha256: verification.snapshot?.bundleSha256 ?? null,
      signingPrivateJwk,
    });
    v2Receipt = built.receipt;
    receiptJws = built.receiptJws;
  }

  return {
    receiptId: v2Receipt?.receiptId ?? `ab_rcpt_${randomUUID().replace(/-/g, "")}`,
    decisionId: verification.decisionId ?? null,
    verifiedAt: v2Receipt?.issuedAt ?? verification.verifiedAt ?? new Date().toISOString(),
    protocol,
    tool,
    idempotencyKey,
    argumentsSha256: argsHash,
    contentDigest: verification.request?.contentDigest ?? null,
    contentDigestCovered: verification.request?.contentDigestCovered ?? false,
    providerId: verification.provider?.id ?? null,
    providerSlug: verification.provider?.slug ?? null,
    signatureAgent: verification.agent?.signatureAgent ?? null,
    keyid: verification.agent?.keyid ?? null,
    tag: verification.tag ?? null,
    bundleId: verification.snapshot?.bundleId ?? null,
    bundleSha256: verification.snapshot?.bundleSha256 ?? null,
    v2: v2Receipt,
    receiptJws,
  };
}

export function formatUcpMcpToolResult(structuredPayload: Record<string, unknown>) {
  return {
    structuredContent: structuredPayload,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(structuredPayload),
      },
    ],
  };
}

export function ensureUcpStructuredContent(
  rpcResponseObj: unknown,
  options?: { onAutoHydrated?: (message: string) => void },
): { modified: boolean; payload: unknown } {
  if (!isRecord(rpcResponseObj) || !isRecord(rpcResponseObj.result)) {
    return { modified: false, payload: rpcResponseObj };
  }

  const res = rpcResponseObj.result;
  if (isRecord(res.structuredContent)) {
    return { modified: false, payload: rpcResponseObj };
  }

  if (Array.isArray(res.content) && res.content.length > 0 && isRecord(res.content[0])) {
    const first = res.content[0];
    if (first.type === "text" && typeof first.text === "string" && first.text.trim().startsWith("{")) {
      try {
        const parsed: unknown = JSON.parse(first.text);
        if (isRecord(parsed)) {
          options?.onAutoHydrated?.(
            "AgentBouncer UCP Guard: result.structuredContent was missing on UCP MCP tool response; auto-hydrated from result.content[0].text.",
          );
          return {
            modified: true,
            payload: {
              ...rpcResponseObj,
              result: {
                ...res,
                structuredContent: parsed,
              },
            },
          };
        }
      } catch {}
    }
  }

  return { modified: false, payload: rpcResponseObj };
}

export type CommerceToolContext = {
  request: Request;
  verification: AgentBouncerVerificationResult;
  tool: string;
  idempotencyKey: string | null;
  receipt: CommerceAuditReceipt;
};

export type CommerceStoreHandlers = {
  searchCatalog?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  lookupCatalog?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  getProduct?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  createCart?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  getCart?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  updateCart?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  cancelCart?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  createCheckout: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  getCheckout?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  updateCheckout?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  completeCheckout: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  cancelCheckout?: (
    args: Record<string, unknown>,
    ctx: CommerceToolContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
};

export type McpToolDescriptor = {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
};

export function createCommerceMcpRouter(
  handlers: CommerceStoreHandlers,
  options?: {
    serverName?: string;
    serverVersion?: string;
    merchantOrigin?: string | null;
    receiptSigningJwk?: Record<string, unknown> | null;
  },
) {
  const serverName = options?.serverName ?? "agentbouncer-commerce-mcp";
  const serverVersion = options?.serverVersion ?? "1.3.0";

  const toolMap = new Map<
    string,
    {
      description: string;
      schema: Record<string, unknown>;
      fn: (
        args: Record<string, unknown>,
        ctx: CommerceToolContext,
      ) => Promise<Record<string, unknown>> | Record<string, unknown>;
    }
  >();

  const register = (
    name: string,
    description: string,
    requiredProps: string[],
    fn:
      | ((
          args: Record<string, unknown>,
          ctx: CommerceToolContext,
        ) => Promise<Record<string, unknown>> | Record<string, unknown>)
      | undefined,
  ) => {
    if (!fn) return;
    toolMap.set(name, {
      description,
      schema: {
        type: "object",
        additionalProperties: true,
        ...(requiredProps.length > 0 ? { required: requiredProps } : {}),
      },
      fn,
    });
  };

  register("search_catalog", "Search store product catalog by query and filters.", [], handlers.searchCatalog);
  register(
    "lookup_catalog",
    "Look up catalog items by IDs or SKUs.",
    [],
    handlers.lookupCatalog ?? handlers.getProduct,
  );
  register(
    "get_product",
    "Retrieve detailed product information, pricing, and availability.",
    [],
    handlers.getProduct ?? handlers.lookupCatalog,
  );

  register("create_cart", "Create a shopping cart with line items.", [], handlers.createCart);
  register("get_cart", "Retrieve an existing shopping cart by ID.", ["id"], handlers.getCart);
  register("update_cart", "Update items in an existing shopping cart.", ["id"], handlers.updateCart);
  register("cancel_cart", "Cancel or clear a shopping cart.", ["id"], handlers.cancelCart);

  register("create_checkout", "Create a UCP checkout session.", [], handlers.createCheckout);
  register("get_checkout", "Get current state of a UCP checkout session.", ["id"], handlers.getCheckout);
  register(
    "update_checkout",
    "Update buyer, fulfillment, or payment details on a UCP checkout session.",
    ["id"],
    handlers.updateCheckout,
  );
  register(
    "complete_checkout",
    "Finalize payment and place the order for a UCP checkout session.",
    ["id"],
    handlers.completeCheckout,
  );
  register("cancel_checkout", "Cancel an active UCP checkout session.", ["id"], handlers.cancelCheckout);

  register("create_checkout_session", "Create an ACP checkout session.", [], handlers.createCheckout);
  register("get_checkout_session", "Get current state of an ACP checkout session.", [], handlers.getCheckout);
  register("update_checkout_session", "Update an ACP checkout session.", [], handlers.updateCheckout);
  register(
    "complete_checkout_session",
    "Complete an ACP checkout session and create an order.",
    [],
    handlers.completeCheckout,
  );
  register("cancel_checkout_session", "Cancel an ACP checkout session.", [], handlers.cancelCheckout);

  function listTools(): McpToolDescriptor[] {
    return Array.from(toolMap.entries()).map(([name, meta]) => ({
      name,
      description: meta.description,
      inputSchema: meta.schema,
    }));
  }

  async function handleRequest(
    request: Request,
    context: { verification: AgentBouncerVerificationResult; operations: ExtractedMcpOperation[] },
  ): Promise<Response> {
    const httpMethod = request.method.toUpperCase();
    if (httpMethod === "DELETE") {
      return new Response(null, {
        status: 204,
        headers: { "cache-control": "no-store" },
      });
    }
    if (httpMethod !== "POST") {
      return new Response(null, {
        status: 405,
        headers: {
          allow: "POST, DELETE",
          "cache-control": "no-store",
        },
      });
    }

    const rawJson = await readLimitedJson(request.clone(), 1024 * 1024);
    const isBatch = Array.isArray(rawJson);
    const entries = isBatch ? rawJson : [rawJson];
    const responses: Array<Record<string, unknown>> = [];
    const inferredOrigin = options?.merchantOrigin ?? new URL(request.url).origin;

    for (const entry of entries) {
      if (!isRecord(entry)) continue;
      const rpcId = typeof entry.id === "string" || typeof entry.id === "number" ? entry.id : null;
      const method = typeof entry.method === "string" ? entry.method : "";

      if (method === "initialize") {
        responses.push({
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            protocolVersion: "2025-06-18",
            capabilities: { tools: {} },
            serverInfo: { name: serverName, version: serverVersion },
          },
        });
        continue;
      }

      if (method === "notifications/initialized") {
        continue;
      }

      if (method === "ping") {
        responses.push({ jsonrpc: "2.0", id: rpcId, result: {} });
        continue;
      }

      if (method === "tools/list") {
        responses.push({
          jsonrpc: "2.0",
          id: rpcId,
          result: { tools: listTools() },
        });
        continue;
      }

      if (method === "tools/call") {
        const params = isRecord(entry.params) ? entry.params : {};
        const toolName = typeof params.name === "string" ? params.name.trim() : "";
        const toolArgs = isRecord(params.arguments) ? params.arguments : {};
        const registered = toolMap.get(toolName);

        if (!registered) {
          responses.push({
            jsonrpc: "2.0",
            id: rpcId,
            error: { code: -32601, message: `Unknown commerce tool: ${toolName}` },
          });
          continue;
        }

        const idempotencyKey = extractIdempotencyKey(request.headers, entry);
        const receipt = buildCommerceAuditReceipt({
          verification: context.verification,
          tool: toolName,
          argumentsPayload: toolArgs,
          idempotencyKey,
          merchantOrigin: inferredOrigin,
          signingPrivateJwk: options?.receiptSigningJwk ?? null,
        });

        const output = await registered.fn(toolArgs, {
          request,
          verification: context.verification,
          tool: toolName,
          idempotencyKey,
          receipt,
        });

        responses.push({
          jsonrpc: "2.0",
          id: rpcId,
          result: formatUcpMcpToolResult(output),
        });
        continue;
      }

      responses.push({
        jsonrpc: "2.0",
        id: rpcId,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }

    if (!isBatch && responses.length === 0) {
      return new Response(null, { status: 202 });
    }

    return Response.json(isBatch ? responses : (responses[0] ?? { jsonrpc: "2.0", id: null, result: {} }), {
      status: 200,
      headers: { "cache-control": "no-store" },
    });
  }

  return {
    listTools,
    handleRequest,
  };
}

export type WithCommerceMcpProtectionOptions = Omit<VerifyMcpRequestOptions, "request"> & {
  idempotencyStore?: IdempotencyStore;
  idempotencyTtlMs?: number;
  requireIdempotencyOnMutations?: boolean;
  ucpDiscovery?: UcpDiscoveryOptions;
  acpDiscovery?: AcpDiscoveryOptions;
  autoHydrateStructuredContent?: boolean;
  onWarning?: (warning: string) => void;
};

function createUcpCompliantDenialIfApplicable(
  request: Request,
  verification: AgentBouncerVerificationResult,
  fallbackResponse: Response,
): Response {
  const isUcpCaller = Boolean(request.headers.get("ucp-agent"));
  if (!isUcpCaller) {
    return fallbackResponse;
  }

  const reason = verification.reason ?? "access_denied";
  if (reason === "content_digest_mismatch" || reason === "body_digest_required") {
    return Response.json(
      {
        status: "error",
        errors: [{ code: "digest_mismatch", message: "Content-Digest does not match request body." }],
      },
      { status: 400, headers: { "cache-control": "no-store" } },
    );
  }

  if (
    reason === "agent_identity_required" ||
    reason === "incomplete_signature" ||
    reason === "signature_agent_required"
  ) {
    return Response.json(
      {
        status: "error",
        errors: [{ code: "signature_missing", message: "Valid RFC 9421 UCP signature is required." }],
      },
      { status: 401, headers: { "cache-control": "no-store" } },
    );
  }

  if (reason === "unknown_keyid") {
    return Response.json(
      {
        status: "error",
        errors: [{ code: "key_not_found", message: "Signing key ID was not found in UCP-Agent profile." }],
      },
      { status: 401, headers: { "cache-control": "no-store" } },
    );
  }

  if (
    reason === "bad_signature" ||
    reason === "malformed_signature_input" ||
    reason === "expired" ||
    reason === "not_yet_valid" ||
    reason === "weak_signature_profile"
  ) {
    return Response.json(
      {
        status: "error",
        errors: [{ code: "signature_invalid", message: verification.detail ?? "RFC 9421 signature verification failed." }],
      },
      { status: 401, headers: { "cache-control": "no-store" } },
    );
  }

  return fallbackResponse;
}

export function withCommerceMcpProtection(
  bouncer: AgentBouncer,
  handler: (
    request: Request,
    context: { verification: AgentBouncerVerificationResult; operations: ExtractedMcpOperation[] },
  ) => Promise<Response> | Response,
  options?: WithCommerceMcpProtectionOptions,
) {
  const idempotencyStore = options?.idempotencyStore ?? new MemoryIdempotencyStore();
  const idempotencyTtlMs = options?.idempotencyTtlMs ?? 86_400_000;
  const requireIdempotency = options?.requireIdempotencyOnMutations ?? false;
  const autoHydrate = options?.autoHydrateStructuredContent ?? true;
  const ucpWellKnown = options?.ucpDiscovery ? createUcpWellKnownHandler(options.ucpDiscovery) : null;
  const acpWellKnown = options?.acpDiscovery ? createAcpWellKnownHandler(options.acpDiscovery) : null;

  return async (request: Request): Promise<Response> => {
    const pathname = new URL(request.url).pathname;

    if (request.method.toUpperCase() === "GET") {
      if (pathname === "/.well-known/ucp" && ucpWellKnown) {
        return ucpWellKnown();
      }
      if (pathname === "/.well-known/acp.json" && acpWellKnown) {
        return acpWellKnown();
      }
    }

    const guard = await verifyMcpRequest(bouncer, { ...options, request });
    if (!guard.allowed) {
      return applyMcpResponseHeaders(
        createUcpCompliantDenialIfApplicable(request, guard.verification, guard.response),
        { decisionId: guard.verification.decisionId, poweredByHeader: options?.poweredByHeader },
      );
    }

    let rawBodyText: string | null = null;
    let parsedRpc: unknown = null;
    const isPost = request.method.toUpperCase() === "POST";

    if (isPost) {
      rawBodyText = await request.clone().text();
      try {
        parsedRpc = JSON.parse(rawBodyText);
      } catch {
        parsedRpc = null;
      }
    }

    const hasMutatingCommerceOp = guard.operations.some(
      (op) => op.tool !== null && MUTATING_COMMERCE_TOOLS.has(op.tool),
    );
    const idempotencyKey = isPost ? extractIdempotencyKey(request.headers, parsedRpc) : null;

    if (hasMutatingCommerceOp && requireIdempotency && !idempotencyKey) {
      return Response.json(
        {
          jsonrpc: "2.0",
          id: guard.operations[0]?.jsonRpcId ?? null,
          error: {
            code: -32602,
            message: "Idempotency-Key header or meta['idempotency-key'] is required for mutating checkout operations.",
            data: { reason: "idempotency_key_required" },
          },
        },
        { status: 400, headers: { "cache-control": "no-store" } },
      );
    }

    const callerScope =
      guard.verification.provider?.id ??
      guard.verification.agent?.keyid ??
      guard.verification.oauth?.sub ??
      "anonymous";
    const scopedIdemKey = idempotencyKey ? `${callerScope}:${idempotencyKey}` : null;
    let payloadHash: string | null = null;

    if (scopedIdemKey && rawBodyText !== null && hasMutatingCommerceOp) {
      const canonicalForHash =
        isRecord(parsedRpc) && isRecord(parsedRpc.params)
          ? JSON.stringify(parsedRpc.params)
          : rawBodyText;
      payloadHash = computeIdempotencyPayloadHash(callerScope, canonicalForHash);

      const existing = await idempotencyStore.get(scopedIdemKey);
      if (existing) {
        if (existing.payloadHash !== payloadHash) {
          return Response.json(
            {
              jsonrpc: "2.0",
              id: guard.operations[0]?.jsonRpcId ?? null,
              error: {
                code: -32009,
                message: "Idempotency-Key conflict: key was already used with different checkout parameters.",
                data: { reason: "idempotency_conflict", code: "idempotency_conflict" },
              },
            },
            { status: 409, headers: { "cache-control": "no-store" } },
          );
        }

        const replayHeaders = new Headers(existing.headers);
        replayHeaders.set("idempotent-replayed", "true");
        return new Response(existing.body, {
          status: existing.status,
          headers: replayHeaders,
        });
      }
    }

    let response = await handler(request, {
      verification: guard.verification,
      operations: guard.operations,
    });

    const isUcpToolCall = guard.operations.some((op) => op.tool !== null && UCP_COMMERCE_TOOLS.has(op.tool));
    const contentType = response.headers.get("content-type") ?? "";

    if ((autoHydrate && isUcpToolCall && contentType.includes("application/json")) || (scopedIdemKey && payloadHash)) {
      const respText = await response.text();
      let finalBody = respText;

      if (autoHydrate && isUcpToolCall && contentType.includes("application/json")) {
        try {
          const respJson: unknown = JSON.parse(respText);
          const hydrated = ensureUcpStructuredContent(respJson, {
            onAutoHydrated: options?.onWarning,
          });
          if (hydrated.modified) {
            finalBody = JSON.stringify(hydrated.payload);
          }
        } catch {}
      }

      const outHeaders = new Headers(response.headers);
      outHeaders.delete("content-length");

      if (scopedIdemKey && payloadHash && response.status >= 200 && response.status < 300) {
        const storedHeaders: Record<string, string> = {};
        outHeaders.forEach((v, k) => {
          storedHeaders[k] = v;
        });
        await idempotencyStore.set(scopedIdemKey, {
          payloadHash,
          status: response.status,
          headers: storedHeaders,
          body: finalBody,
          expiresAtMs: Date.now() + idempotencyTtlMs,
        });
      }

      response = new Response(finalBody, {
        status: response.status,
        headers: outHeaders,
      });
    }

    return applyMcpResponseHeaders(response, {
      decisionId: guard.verification.decisionId,
      poweredByHeader: options?.poweredByHeader,
    });
  };
}