// SDK/src/digest.ts
import { createHash, timingSafeEqual } from "node:crypto";

export type DigestBody = string | Uint8Array | ArrayBuffer;

export function bodyToBytes(body: DigestBody): Uint8Array {
  if (typeof body === "string") {
    return new TextEncoder().encode(body);
  }

  if (body instanceof Uint8Array) {
    return body;
  }

  return new Uint8Array(body);
}

export function createContentDigest(body: DigestBody): string {
  const digest = createHash("sha256").update(bodyToBytes(body)).digest("base64");

  return `sha-256=:${digest}:`;
}

function extractSha256Digest(value: string): Buffer | null {
  const match = value.match(/(?:^|,\s*)sha-256=:([^:]+):(?:\s*,|$)/i);

  if (!match?.[1]) {
    return null;
  }

  try {
    return Buffer.from(match[1], "base64");
  } catch {
    return null;
  }
}

export function verifyContentDigest(body: DigestBody, headerValue: string): boolean {
  const expected = extractSha256Digest(headerValue);

  if (!expected) {
    return false;
  }

  const actual = createHash("sha256").update(bodyToBytes(body)).digest();

  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function verifyRequestContentDigest(
  request: Request,
  maxBodyBytes = 1024 * 1024,
): Promise<{
  present: boolean;
  valid: boolean | null;
  contentDigest: string | null;
}> {
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 0) {
    throw new Error("invalid_max_body_bytes");
  }

  const contentDigest = request.headers.get("content-digest");

  if (!contentDigest) {
    return {
      present: false,
      valid: null,
      contentDigest: null,
    };
  }

  const match = /^sha-256=:([A-Za-z0-9+/]{43}=):$/.exec(contentDigest.trim());
  const encodedDigest = match?.[1];

  if (encodedDigest === undefined) {
    return {
      present: true,
      valid: false,
      contentDigest,
    };
  }

  const expected = Buffer.from(encodedDigest, "base64");

  if (expected.length !== 32 || expected.toString("base64") !== encodedDigest) {
    return {
      present: true,
      valid: false,
      contentDigest,
    };
  }

  const hash = createHash("sha256");
  const reader = request.clone().body?.getReader();
  let total = 0;

  if (reader) {
    try {
      while (true) {
        const part = await reader.read();

        if (part.done) {
          break;
        }

        total += part.value.byteLength;

        if (total > maxBodyBytes) {
          void reader.cancel().catch(() => {});
          throw new Error("request_body_too_large");
        }

        hash.update(part.value);
      }
    } finally {
      reader.releaseLock();
    }
  }

  const actual = hash.digest();

  return {
    present: true,
    valid: timingSafeEqual(actual, expected),
    contentDigest,
  };
}