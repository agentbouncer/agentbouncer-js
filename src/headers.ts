//SDK/src/headers.ts
const SENSITIVE_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

const COOKIE_ONLY_HEADERS = new Set(["cookie", "set-cookie"]);

export function collectVerificationHeaders(
  source: Headers,
  additionalHeaders?: HeadersInit,
) {
  const result = new Headers();

  for (const [name, value] of source.entries()) {
    const lowerName = name.toLowerCase();

    if (SENSITIVE_HEADERS.has(lowerName)) {
      continue;
    }

    result.set(name, value);
  }

  if (additionalHeaders) {
    const additional = new Headers(additionalHeaders);

    for (const [name, value] of additional.entries()) {
      const lowerName = name.toLowerCase();

      if (SENSITIVE_HEADERS.has(lowerName)) {
        continue;
      }

      result.set(name, value);
    }
  }

  return Object.fromEntries(result.entries());
}

/**
 * Used strictly for local in-memory RFC 9421 verification (never transmitted to telemetry).
 * Preserves `authorization` and `x-api-key` because Google UCP (`sig-ucp`) includes `authorization`
 * in `Signature-Input` whenever account-linking OAuth tokens are sent.
 */
export function collectInMemorySignatureHeaders(source: Headers): Record<string, string> {
  const result = new Headers();

  for (const [name, value] of source.entries()) {
    if (COOKIE_ONLY_HEADERS.has(name.toLowerCase())) {
      continue;
    }
    result.set(name, value);
  }

  return Object.fromEntries(result.entries());
}