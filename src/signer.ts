//SDK/src/signer.ts
import { randomBytes } from "node:crypto";
import { createContentDigest } from "./digest.js";
import { AgentBouncerError } from "./errors.js";
import { deriveRfc9421Components, loadPrivateJwkSigner, sfString } from "./jwk-crypto.js";

const SUPPORTED_SIGNER_TAGS = new Set(["web-bot-auth", "ucp-rest-request"]);

export type AgentBouncerSignerOptions = {
  privateJwk: Record<string, unknown>;
  keyId?: string;
  signatureAgent: string;
  tag?: string;
  label?: string;
  expiresInMs?: number;
};

export type SignAgentRequestOptions = {
  url: string;
  method?: string;
  headers?: HeadersInit;
  body?: string | Uint8Array | null;
  accessToken?: string | null;
};

export type SignAgentJsonRequestOptions = Omit<SignAgentRequestOptions, "body"> & {
  json: unknown;
};

function toRequestBody(body: string | Uint8Array | null): BodyInit | null {
  if (body === null || typeof body === "string") {
    return body;
  }

  const copy = new Uint8Array(body.byteLength);
  copy.set(body);

  return copy.buffer;
}

function normalizeSignatureAgent(value: string): string {
  const trimmed = value.trim();

  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    let decoded: unknown;
    try {
      decoded = JSON.parse(trimmed);
    } catch (cause) {
      throw new AgentBouncerError("Invalid quoted Signature-Agent value.", {
        code: "invalid_signature_agent",
        cause,
      });
    }
    if (typeof decoded !== "string" || !decoded.trim()) {
      throw new AgentBouncerError("Signature-Agent is required.", {
        code: "missing_signature_agent",
      });
    }
    return sfString(decoded.trim().replace(/\/+$/, ""));
  }

  const cleaned = trimmed.replace(/\/+$/, "");
  if (!cleaned) {
    throw new AgentBouncerError("Signature-Agent is required.", {
      code: "missing_signature_agent",
    });
  }
  return sfString(cleaned);
}

function normalizeUcpProfileHeader(value: string): string {
  const trimmed = value.trim().replace(/^"+|"+$/g, "");
  if (trimmed.toLowerCase().startsWith("profile=")) {
    return trimmed;
  }
  return `profile=${sfString(trimmed)}`;
}

function normalizeBearerToken(value: string) {
  const trimmed = value.trim();
  const match = trimmed.match(/^Bearer\s+(.+)$/i);

  return match?.[1]?.trim() || trimmed;
}

export class AgentBouncerSigner {
  private readonly keyId: string;
  private readonly signatureAgent: string;
  private readonly rawAgentInput: string;
  private readonly expiresInMs: number;
  private readonly tag: string;
  private readonly label: string;
  private readonly httpSigAlg: string;
  private readonly signFn: (data: Uint8Array) => Uint8Array;

  constructor(options: AgentBouncerSignerOptions) {
    const keyId = options.keyId ?? (typeof options.privateJwk.kid === "string" ? options.privateJwk.kid : null);

    if (!keyId || !keyId.trim()) {
      throw new AgentBouncerError("A signing key ID is required.", {
        code: "missing_signing_key_id",
      });
    }

    if (!options.signatureAgent?.trim()) {
      throw new AgentBouncerError("Signature-Agent is required.", {
        code: "missing_signature_agent",
      });
    }

    this.keyId = keyId.trim();
    sfString(this.keyId);
    this.tag = options.tag?.trim() || "web-bot-auth";

    if (!SUPPORTED_SIGNER_TAGS.has(this.tag)) {
      throw new AgentBouncerError("This SDK supports only the web-bot-auth tag (or ucp-rest-request for UCP).", {
        code: "unsupported_signature_tag",
      });
    }

    this.label = options.label?.trim() || (this.tag === "ucp-rest-request" ? "sig-ucp" : "sig1");
    this.rawAgentInput = options.signatureAgent.trim();
    this.signatureAgent = normalizeSignatureAgent(options.signatureAgent);
    this.expiresInMs = options.expiresInMs ?? 60_000;

    if (
      !Number.isInteger(this.expiresInMs) ||
      this.expiresInMs < 1_000 ||
      this.expiresInMs > 300_000
    ) {
      throw new AgentBouncerError("expiresInMs must be an integer between 1000 and 300000.", {
        code: "invalid_signature_window",
      });
    }

    const loaded = loadPrivateJwkSigner(options.privateJwk);
    this.httpSigAlg = loaded.algorithm;
    this.signFn = loaded.sign;
  }

  async sign(options: SignAgentRequestOptions): Promise<Request> {
    const method = (options.method ?? "GET").toUpperCase();
    const body = options.body ?? null;

    if (body !== null && (method === "GET" || method === "HEAD")) {
      throw new AgentBouncerError(`${method} requests cannot contain a body.`, {
        code: "body_not_allowed",
      });
    }

    const requestBody = toRequestBody(body);
    const headers = new Headers(options.headers);

    headers.delete("signature");
    headers.delete("signature-input");

    const isUcp = this.tag === "ucp-rest-request";
    if (isUcp) {
      if (!headers.has("ucp-agent")) {
        headers.set("ucp-agent", normalizeUcpProfileHeader(this.rawAgentInput));
      }
    } else {
      headers.set("signature-agent", this.signatureAgent);
    }

    if (options.accessToken) {
      headers.set("authorization", `Bearer ${normalizeBearerToken(options.accessToken)}`);
    }

    if (body !== null && !headers.has("content-type")) {
      headers.set(
        "content-type",
        typeof body === "string" ? "text/plain;charset=UTF-8" : "application/octet-stream",
      );
    }

    const covered: string[] = isUcp
      ? ["@method", "@path", "@authority", ...(new URL(options.url).search ? ["@query"] : [])]
      : ["@authority", "signature-agent", "@method", "@path", "@query"];

    if (headers.has("content-type")) {
      covered.push("content-type");
    }

    if (isUcp && headers.has("authorization")) {
      covered.push("authorization");
    }

    const methodRequiresDigest = method === "POST" || method === "PUT" || method === "PATCH";

    if (body !== null || methodRequiresDigest || headers.has("content-digest")) {
      headers.set("content-digest", createContentDigest(body ?? ""));
      covered.push("content-digest");
    }

    if (isUcp && headers.has("idempotency-key")) {
      covered.push("idempotency-key");
    }

    const derived = deriveRfc9421Components(options.url, method);
    const nowMs = Date.now();
    const created = Math.floor(nowMs / 1000);
    const expires = Math.max(created + 1, Math.floor((nowMs + this.expiresInMs) / 1000));
    const nonce = randomBytes(32).toString("base64url");

    const coveredSerialized = covered.map((c) => sfString(c)).join(" ");
    const sigParams =
      `(${coveredSerialized})` +
      `;created=${created}` +
      `;keyid=${sfString(this.keyId)}` +
      `;alg=${sfString(this.httpSigAlg)}` +
      `;expires=${expires}` +
      `;nonce=${sfString(nonce)}` +
      `;tag=${sfString(this.tag)}`;

    const baseLines = covered.map((comp) => {
      const value = comp.startsWith("@") ? derived[comp]! : headers.get(comp)!.trim();
      return `${sfString(comp)}: ${value}`;
    });
    baseLines.push(`"@signature-params": ${sigParams}`);

    const rawSig = this.signFn(new TextEncoder().encode(baseLines.join("\n")));
    const encodedSig = Buffer.from(rawSig).toString("base64");

    headers.set("signature-input", `${this.label}=${sigParams}`);
    headers.set("signature", `${this.label}=:${encodedSig}:`);

    return new Request(options.url, {
      method,
      headers,
      body: requestBody,
    });
  }

  async signJson(options: SignAgentJsonRequestOptions): Promise<Request> {
    const headers = new Headers(options.headers);

    if (!headers.has("content-type")) {
      headers.set("content-type", "application/json");
    }

    return this.sign({
      ...options,
      method: options.method ?? "POST",
      headers,
      body: JSON.stringify(options.json),
    });
  }
}

export function createAgentBouncerSigner(options: AgentBouncerSignerOptions) {
  return new AgentBouncerSigner(options);
}