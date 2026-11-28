//SDK/src/signer.ts
import { generateNonce, sign as signWebBotRequest } from "web-bot-auth";
import { signerFromJWK } from "web-bot-auth/crypto";
import { AgentBouncerError } from "./errors.js";
import { createContentDigest } from "./digest.js";

export type AgentBouncerSignerOptions = {
  privateJwk: Record<string, unknown>;
  keyId?: string;
  signatureAgent: string;
  tag?: string;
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

function normalizeSignatureAgent(value: string) {
  const trimmed = value.trim();

  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed;
  }

  return JSON.stringify(trimmed.replace(/\/+$/, ""));
}

function normalizeBearerToken(value: string) {
  const trimmed = value.trim();
  const match = trimmed.match(/^Bearer\s+(.+)$/i);

  return match?.[1]?.trim() || trimmed;
}

export class AgentBouncerSigner {
  private readonly privateJwk: Record<string, unknown>;
  private readonly keyId: string;
  private readonly signatureAgent: string;
  private readonly expiresInMs: number;
  private readonly tag: string;

  constructor(options: AgentBouncerSignerOptions) {
    const keyId = options.keyId ?? (typeof options.privateJwk.kid === "string" ? options.privateJwk.kid : null);

    if (!keyId) {
      throw new AgentBouncerError("A signing key ID is required.", {
        code: "missing_signing_key_id",
      });
    }

    if (!options.signatureAgent?.trim()) {
      throw new AgentBouncerError("Signature-Agent is required.", {
        code: "missing_signature_agent",
      });
    }

    this.privateJwk = options.privateJwk;
    this.keyId = keyId;
    this.tag = options.tag?.trim() || "web-bot-auth";

    if (this.tag !== "web-bot-auth") {
      throw new AgentBouncerError("This SDK supports only the web-bot-auth tag.", {
        code: "unsupported_signature_tag",
      });
    }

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

    headers.set("signature-agent", this.signatureAgent);

    if (options.accessToken) {
      headers.set("authorization", `Bearer ${normalizeBearerToken(options.accessToken)}`);
    }

    if (body !== null && !headers.has("content-type")) {
      headers.set(
        "content-type",
        typeof body === "string" ? "text/plain;charset=UTF-8" : "application/octet-stream",
      );
    }

    const additionalComponents: string[] = ["@method", "@path", "@query"];

    if (headers.has("content-type")) {
      additionalComponents.push("content-type");
    }

    const methodRequiresDigest = method === "POST" || method === "PUT" || method === "PATCH";

    if (body !== null || methodRequiresDigest || headers.has("content-digest")) {
      headers.set("content-digest", createContentDigest(body ?? ""));
      additionalComponents.push("content-digest");
    }

    const unsignedRequest = new Request(options.url, {
      method,
      headers,
      body: requestBody,
    });

    const importedSigner = await signerFromJWK(this.privateJwk as JsonWebKey);

    const signer = {
      algorithm: importedSigner.algorithm,
      keyid: this.keyId,
      sign: (data: Uint8Array) => importedSigner.sign(data),
    };

    const now = new Date();

    const fields = await signWebBotRequest(unsignedRequest, {
      signer,
      created: now,
      expires: new Date(now.getTime() + this.expiresInMs),
      nonce: generateNonce(),
      additionalComponents,
    });

    headers.set("signature", fields.signature);
    headers.set("signature-input", fields.signatureInput);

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
      headers,
      body: JSON.stringify(options.json),
    });
  }
}

export function createAgentBouncerSigner(options: AgentBouncerSignerOptions) {
  return new AgentBouncerSigner(options);
}