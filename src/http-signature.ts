//SDK/src/http-signature.ts
import { createHash } from "node:crypto";
import { isInnerList, parseDictionary } from "structured-headers";
import { verify } from "web-bot-auth";
import { verifierFromJWK } from "web-bot-auth/crypto";

import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { canonicalSignatureAgent } from "./contracts.js";
import type { AgentBouncerReplayStore } from "./replay-store.js";
import type { VerifyPayloadOptions } from "./types.js";

const MAX_WINDOW_SECONDS = 300;
const CLOCK_SKEW_SECONDS = 30;

const SUPPORTED_TAGS = new Set(["web-bot-auth"]);

export type HttpSignatureResult =
  | {
      status: "absent";
    }
  | {
      status: "invalid";
      reason: string;
      detail: string;
      checks: Record<string, string>;
      signatureAgent?: string | null;
      keyid?: string | null;
      tag?: string | null;
    }
  | {
      status: "valid";
      provider: AgentBouncerPolicyBundle["providers"][number] | null;
      projectKey: AgentBouncerPolicyBundle["projectKeys"][number] | null;
      signatureAgent: string;
      keyid: string;
      tag: string;
      contentDigest: string | null;
      contentDigestCovered: boolean;
      created: number;
      expires: number;
    };

const WELL_KNOWN_DIRECTORY_SUFFIX = "/.well-known/http-message-signatures-directory";

function normalizeSignatureAgent(value: string | null) {
  if (!value) return null;

  let raw = value.trim();
  const dictMatch = /^[a-zA-Z0-9_-]+=\s*("[^"]+")(?:\s*;.*)?$/.exec(raw);
  if (dictMatch?.[1]) {
    raw = dictMatch[1];
  }

  try {
    let canonical = canonicalSignatureAgent(raw);
    if (canonical.toLowerCase().endsWith(WELL_KNOWN_DIRECTORY_SUFFIX)) {
      canonical = canonical.slice(0, -WELL_KNOWN_DIRECTORY_SUFFIX.length) || canonical;
    }

    const parsed = new URL(canonical);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) {
      return null;
    }

    return canonical;
  } catch {
    return null;
  }
}

function getHeader(headers: Headers, name: string) {
  return headers.get(name);
}

function parseSignatureInput(input: string | null) {
  const invalid = {
    valid: false,
    keyid: null as string | null,
    tag: null as string | null,
    created: null as number | null,
    expires: null as number | null,
    covered: [] as string[],
  };

  if (!input) {
    return invalid;
  }

  try {
    const dictionary = parseDictionary(input);

    if (dictionary.size !== 1) {
      return invalid;
    }

    const firstPair = dictionary.entries().next().value;
    if (!firstPair) {
      return invalid;
    }

    const [sigLabel, entry] = firstPair;

    if (!entry || !isInnerList(entry)) {
      return invalid;
    }

    const [components, parameters] = entry;

    const keyid = parameters.get("keyid");
    const tag = parameters.get("tag");
    const created = parameters.get("created");
    const expires = parameters.get("expires");

    if (
      typeof keyid !== "string" ||
      keyid.length === 0 ||
      typeof tag !== "string" ||
      typeof created !== "number" ||
      typeof expires !== "number" ||
      !Number.isSafeInteger(created) ||
      !Number.isSafeInteger(expires) ||
      created < 0 ||
      expires <= created
    ) {
      return invalid;
    }

    const covered: string[] = [];

    for (const [name, componentParameters] of components) {
      const isAllowedDictKeyParam =
        name === "signature-agent" &&
        componentParameters.size === 1 &&
        componentParameters.get("key") === sigLabel;

      if (
        typeof name !== "string" ||
        (componentParameters.size !== 0 && !isAllowedDictKeyParam) ||
        covered.includes(name)
      ) {
        return invalid;
      }

      covered.push(name);
    }

    return {
      valid: true,
      keyid,
      tag,
      created,
      expires,
      covered,
    };
  } catch {
    return invalid;
  }
}

function signatureDigest(principalId: string, signatureBytes: Uint8Array) {
  return createHash("sha256").update(principalId).update("\0").update(signatureBytes).digest("hex");
}

export async function verifyHttpSignature(params: {
  bundle: AgentBouncerPolicyBundle;
  payload: VerifyPayloadOptions;
  replayStore: AgentBouncerReplayStore;
}): Promise<HttpSignatureResult> {
  const { bundle, payload, replayStore } = params;

  const headers = new Headers(payload.headers);

  const signature = payload.signature ?? getHeader(headers, "signature");
  const signatureInput = payload.signatureInput ?? getHeader(headers, "signature-input");
  const rawSignatureAgent = payload.signatureAgent ?? getHeader(headers, "signature-agent");
  const signatureAgent = normalizeSignatureAgent(rawSignatureAgent);
  const method = (payload.method ?? "GET").toUpperCase();
  const targetUrl = new URL(payload.url);

  const { valid: signatureInputValid, keyid, tag, created, expires, covered } = parseSignatureInput(signatureInput);

  const failure = (reason: string, detail: string, checks: Record<string, string>): HttpSignatureResult => ({
    status: "invalid",
    reason,
    detail,
    checks,
    signatureAgent,
    keyid,
    tag,
  });

  if (!signature && !signatureInput) {
    return {
      status: "absent",
    };
  }

  if (!signature || !signatureInput) {
    return failure("incomplete_signature", "Both Signature and Signature-Input are required.", {
      signature: "invalid",
    });
  }

  if (!signatureInputValid) {
    return failure("malformed_signature_input", "Signature-Input does not match the supported signature profile.", {
      signature: "invalid",
      timestamp: "invalid",
      replay: "unknown",
      provider: "unknown",
      projectKey: "unknown",
      policy: "blocked",
    });
  }

  if (!signatureAgent) {
    return failure("signature_agent_required", "Signature-Agent header is required.", {
      signature: "invalid",
      timestamp: "unknown",
      replay: "unknown",
      provider: "unknown",
      projectKey: "unknown",
      policy: "blocked",
    });
  }

  if (!keyid) {
    return failure("no_keyid", "Signature-Input has no keyid.", {
      signature: "invalid",
      timestamp: "unknown",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  if (created === null || expires === null) {
    return failure("signature_time_required", "Signature-Input must contain created and expires.", {
      signature: "invalid",
      timestamp: "missing",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  const nowSeconds = Math.floor(Date.now() / 1000);

  if (created > nowSeconds + CLOCK_SKEW_SECONDS) {
    return failure("not_yet_valid", "Signature is not yet valid.", {
      signature: "unknown",
      timestamp: "not_yet_valid",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  if (expires < nowSeconds - CLOCK_SKEW_SECONDS) {
    return failure("expired", "Signature is expired.", {
      signature: "unknown",
      timestamp: "expired",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  if (expires - created > MAX_WINDOW_SECONDS) {
    return failure("window_too_long", "Signature validity window exceeds 300 seconds.", {
      signature: "unknown",
      timestamp: "window_too_long",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  const projectKey =
    bundle.projectKeys.find(
      (candidate) =>
        candidate.kid === keyid && normalizeSignatureAgent(candidate.signatureAgent) === signatureAgent,
    ) ?? null;

  let provider: AgentBouncerPolicyBundle["providers"][number] | null = null;
  let providerKey: AgentBouncerPolicyBundle["providers"][number]["keys"][number] | null = null;

  if (!projectKey && signatureAgent) {
    provider =
      bundle.providers.find(
        (candidate) =>
          normalizeSignatureAgent(candidate.signatureAgent) === signatureAgent &&
          candidate.keys.some((key) => key.kid === keyid),
      ) ?? null;

    providerKey = provider?.keys.find((key) => key.kid === keyid) ?? null;
  }

  if (!projectKey && !providerKey) {
    const mismatchedProjectKey = bundle.projectKeys.find((candidate) => candidate.kid === keyid) ?? null;
    if (mismatchedProjectKey) {
      return failure(
        "signature_agent_mismatch",
        `Signature-Agent header does not match the configured Signature-Agent for project key "${keyid}".`,
        {
          signature: "unknown",
          signatureAgent: "mismatch",
          timestamp: "valid",
          replay: "unknown",
          provider: "unknown",
          projectKey: "known",
          policy: "blocked",
        },
      );
    }

    return failure("unknown_keyid", "keyid is not present in the current policy bundle.", {
      signature: "unknown",
      timestamp: "valid",
      replay: "unknown",
      provider: "unknown",
      projectKey: "unknown",
      policy: "blocked",
    });
  }

  const keyNow = Date.now();
  const keyExpiresAt = projectKey?.expiresAt ?? providerKey?.expiresAt ?? null;
  const keyNotBefore = providerKey?.notBefore ?? null;

  if (keyExpiresAt && new Date(keyExpiresAt).getTime() <= keyNow) {
    return failure("key_expired", "Signing key is expired.", {
      signature: "unknown",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  if (keyNotBefore && new Date(keyNotBefore).getTime() > keyNow) {
    return failure("key_not_yet_valid", "Signing key is not yet valid.", {
      signature: "unknown",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  const resolvedJwk = projectKey ? projectKey.publicJwk : providerKey!.jwk;

  let authenticatedSignature: Uint8Array;
  let replayPrincipalId: string;

  try {
    const verificationHeaders = new Headers(headers);

    verificationHeaders.set("signature", signature);
    verificationHeaders.set("signature-input", signatureInput);

    if (rawSignatureAgent) {
      verificationHeaders.set("signature-agent", rawSignatureAgent);
    }

    if (payload.bodyDigest) {
      verificationHeaders.set("content-digest", payload.bodyDigest);
    }

    const request = new Request(targetUrl, {
      method,
      headers: verificationHeaders,
    });

    const importedVerifier = await verifierFromJWK(resolvedJwk as JsonWebKey);

    const localVerifier = {
      algorithm: importedVerifier.algorithm,
      keyid,
      verify: (data: Uint8Array, signatureBytes: Uint8Array) => importedVerifier.verify(data, signatureBytes),
    };

    const authenticated = await verify(request, {
      resolver: (candidate) => {
        if (
          candidate.keyid !== keyid ||
          (candidate.algorithm !== undefined && candidate.algorithm !== importedVerifier.algorithm)
        ) {
          throw new Error("signature_key_mismatch");
        }

        return localVerifier;
      },
      maxAge: MAX_WINDOW_SECONDS,
      clockSkew: CLOCK_SKEW_SECONDS,
    });

    authenticatedSignature = authenticated.signature;
    replayPrincipalId = `jwk:${importedVerifier.keyid ?? keyid}`;
  } catch {
    return failure("bad_signature", "Signature verification failed.", {
      signature: "invalid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  const methodHasBody = method === "POST" || method === "PUT" || method === "PATCH";
  const requiresComputedBodyDigest = projectKey
    ? methodHasBody || payload.bodyPresent === true || headers.has("content-digest") || covered.includes("content-digest")
    : headers.has("content-digest") || covered.includes("content-digest");

  if (requiresComputedBodyDigest && !payload.bodyDigest) {
    return failure("body_digest_required", "A digest computed from the actual request body is required.", {
      signature: "valid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  const requiredComponents = projectKey
    ? [
        "@method",
        "@authority",
        "@path",
        "@query",
        "signature-agent",
        ...(headers.has("content-type") ? ["content-type"] : []),
        ...(requiresComputedBodyDigest ? ["content-digest"] : []),
      ]
    : [
        "@authority",
        "signature-agent",
        ...(requiresComputedBodyDigest ? ["content-digest"] : []),
      ];

  const missingComponents = requiredComponents.filter((component) => !covered.includes(component));

  if (missingComponents.length > 0) {
    return failure("weak_signature_profile", `Signature does not cover: ${missingComponents.join(", ")}`, {
      signature: "valid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  if (!tag || !SUPPORTED_TAGS.has(tag)) {
    return failure("unsupported_tag", "Signature tag is missing or unsupported.", {
      signature: "valid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  if (payload.expectedTag && tag !== payload.expectedTag) {
    return failure("tag_mismatch", "Signature tag does not match expectedTag.", {
      signature: "valid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  const replayAccepted = await replayStore.consume(
    signatureDigest(replayPrincipalId, authenticatedSignature),
    new Date((expires + CLOCK_SKEW_SECONDS) * 1000),
  );

  if (!replayAccepted) {
    return failure("replay_detected", "This signature has already been used.", {
      signature: "valid",
      timestamp: "valid",
      replay: "detected",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  return {
    status: "valid",
    provider,
    projectKey,
    signatureAgent,
    keyid,
    tag: tag!,
    contentDigest: payload.bodyDigest ?? null,
    contentDigestCovered: covered.includes("content-digest") && Boolean(payload.bodyDigest),
    created,
    expires,
  };
}