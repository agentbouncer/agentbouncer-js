//SDK/src/http-signature.ts
import { createHash } from "node:crypto";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { canonicalSignatureAgent } from "./contracts.js";
import { deriveRfc9421Components, loadPublicJwkVerifier, sfString } from "./jwk-crypto.js";
import type { AgentBouncerReplayStore } from "./replay-store.js";
import type { UcpDynamicProviderResolver, VerifyPayloadOptions } from "./types.js";
import { canonicalUcpOrigin, isGoogleUcpHost, parseUcpAgentHeader } from "./ucp-resolver.js";

const MAX_WINDOW_SECONDS = 300;
const CLOCK_SKEW_SECONDS = 30;
const MAX_CANDIDATE_SIGNATURES = 5;

const SUPPORTED_WBA_TAGS = new Set(["web-bot-auth"]);
const SUPPORTED_UCP_TAGS = new Set(["ucp-rest-request", "ucp", "ucp-webhook", "ucp-order-webhook"]);
const WELL_KNOWN_DIRECTORY_SUFFIX = "/.well-known/http-message-signatures-directory";
const WELL_KNOWN_UCP_SUFFIXES = ["/.well-known/ucp.json", "/.well-known/ucp"];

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
      protocol: "web-bot-auth" | "google_ucp" | "ucp";
      provider: AgentBouncerPolicyBundle["providers"][number] | null;
      projectKey: AgentBouncerPolicyBundle["projectKeys"][number] | null;
      signatureAgent: string;
      ucpProfileUrl?: string | null;
      keyid: string;
      tag: string;
      contentDigest: string | null;
      contentDigestCovered: boolean;
      created: number;
      expires: number;
    };

function normalizeSignatureAgent(value: string | null): string | null {
  if (!value) return null;

  let raw = value.trim();
  const dictMatch = /^[a-zA-Z0-9_.*-]+=\s*("[^"]+")(?:\s*;.*)?$/.exec(raw);
  if (dictMatch?.[1]) {
    raw = dictMatch[1];
  }

  try {
    let canonical = canonicalSignatureAgent(raw);
    const lower = canonical.toLowerCase();
    if (lower.endsWith(WELL_KNOWN_DIRECTORY_SUFFIX)) {
      canonical = canonical.slice(0, -WELL_KNOWN_DIRECTORY_SUFFIX.length) || canonical;
    } else {
      for (const suffix of WELL_KNOWN_UCP_SUFFIXES) {
        if (lower.endsWith(suffix)) {
          canonical = canonical.slice(0, -suffix.length) || canonical;
          break;
        }
      }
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

function splitTopLevelDictionaryMembers(rawHeader: string): string[] {
  const members: string[] = [];
  let inQuotes = false;
  let escaped = false;
  let parenDepth = 0;
  let start = 0;

  for (let i = 0; i < rawHeader.length; i += 1) {
    const ch = rawHeader[i]!;
    if (inQuotes) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inQuotes = false;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === "(") {
      parenDepth += 1;
    } else if (ch === ")" && parenDepth > 0) {
      parenDepth -= 1;
    } else if (ch === "," && parenDepth === 0) {
      const slice = rawHeader.slice(start, i).trim();
      if (slice) members.push(slice);
      start = i + 1;
    }
  }

  const tail = rawHeader.slice(start).trim();
  if (tail) members.push(tail);
  return members;
}

function parseSfQuoted(s: string, startIdx: number): { value: string; nextIdx: number } | null {
  if (startIdx >= s.length || s[startIdx] !== '"') return null;
  let idx = startIdx + 1;
  let out = "";

  while (idx < s.length) {
    const ch = s[idx]!;
    if (ch === "\\") {
      idx += 1;
      const next = s[idx];
      if (next !== '"' && next !== "\\") return null;
      out += next;
      idx += 1;
    } else if (ch === '"') {
      return { value: out, nextIdx: idx + 1 };
    } else {
      const code = ch.charCodeAt(0);
      if (code < 0x20 || code > 0x7e) return null;
      out += ch;
      idx += 1;
    }
  }

  return null;
}

type ParsedSignatureEntry = {
  label: string;
  keyid: string;
  tag: string | null;
  alg: string | null;
  created: number;
  expires: number | null;
  components: Array<{ name: string; dictKey: string | null }>;
  covered: string[];
  canonicalSigParams: string;
};

function parseSingleSignatureInputMember(rawMember: string): ParsedSignatureEntry | null {
  const trimmed = rawMember.trim();
  const labelMatch = /^([a-z_*][a-z0-9_.*-]*)\s*=\s*\(/.exec(trimmed);
  if (!labelMatch?.[1]) return null;

  const sigLabel = labelMatch[1];
  const eqIdx = trimmed.indexOf("=");
  let pos = eqIdx + 1;
  while (pos < trimmed.length && (trimmed[pos] === " " || trimmed[pos] === "\t")) pos += 1;
  if (trimmed[pos] !== "(") return null;
  pos += 1;

  const components: Array<{ name: string; dictKey: string | null }> = [];
  const seenNames = new Set<string>();
  let closedList = false;

  while (pos < trimmed.length) {
    while (pos < trimmed.length && (trimmed[pos] === " " || trimmed[pos] === "\t")) pos += 1;
    if (trimmed[pos] === ")") {
      pos += 1;
      closedList = true;
      break;
    }

    const parsedComp = parseSfQuoted(trimmed, pos);
    if (!parsedComp || !parsedComp.value || seenNames.has(parsedComp.value)) return null;
    const compName = parsedComp.value;
    pos = parsedComp.nextIdx;

    let dictKey: string | null = null;
    if (trimmed[pos] === ";") {
      pos += 1;
      if (!trimmed.startsWith("key=", pos) || (compName !== "signature-agent" && compName !== "ucp-agent")) {
        return null;
      }
      pos += 4;
      const parsedKey = parseSfQuoted(trimmed, pos);
      if (!parsedKey || !parsedKey.value) return null;
      if (compName === "signature-agent" && parsedKey.value !== sigLabel) return null;
      dictKey = parsedKey.value;
      pos = parsedKey.nextIdx;
    }

    if (pos < trimmed.length && trimmed[pos] !== " " && trimmed[pos] !== "\t" && trimmed[pos] !== ")") {
      return null;
    }

    seenNames.add(compName);
    components.push({ name: compName, dictKey });
  }

  if (!closedList) return null;

  const paramsOrdered: Array<{ key: string; val: string | number }> = [];
  const paramsMap = new Map<string, string | number>();

  while (pos < trimmed.length) {
    while (pos < trimmed.length && (trimmed[pos] === " " || trimmed[pos] === "\t")) pos += 1;
    if (pos >= trimmed.length) break;
    if (trimmed[pos] !== ";") return null;
    pos += 1;
    while (pos < trimmed.length && (trimmed[pos] === " " || trimmed[pos] === "\t")) pos += 1;

    const keyStart = pos;
    while (pos < trimmed.length && /[a-z0-9_.*-]/.test(trimmed[pos]!)) pos += 1;
    const pkey = trimmed.slice(keyStart, pos);
    if (!pkey || paramsMap.has(pkey) || trimmed[pos] !== "=") return null;
    pos += 1;

    if (pos >= trimmed.length) return null;
    let pval: string | number;
    if (trimmed[pos] === '"') {
      const pStr = parseSfQuoted(trimmed, pos);
      if (!pStr) return null;
      pval = pStr.value;
      pos = pStr.nextIdx;
    } else {
      const intStart = pos;
      if (trimmed[pos] === "-") pos += 1;
      while (pos < trimmed.length && /\d/.test(trimmed[pos]!)) pos += 1;
      const numTxt = trimmed.slice(intStart, pos);
      if (!numTxt || numTxt === "-") return null;
      pval = Number(numTxt);
      if (!Number.isSafeInteger(pval)) return null;
    }

    paramsMap.set(pkey, pval);
    paramsOrdered.push({ key: pkey, val: pval });
  }

  const keyid = paramsMap.get("keyid");
  const rawTag = paramsMap.get("tag");
  const rawAlg = paramsMap.get("alg");
  const created = paramsMap.get("created");
  const rawExpires = paramsMap.get("expires");

  if (
    typeof keyid !== "string" ||
    !keyid ||
    (rawTag !== undefined && typeof rawTag !== "string") ||
    typeof created !== "number" ||
    created < 0 ||
    (rawExpires !== undefined && (typeof rawExpires !== "number" || rawExpires <= created))
  ) {
    return null;
  }

  const compTokens = components.map(({ name, dictKey }) =>
    dictKey !== null ? `${sfString(name)};key=${sfString(dictKey)}` : sfString(name),
  );
  const paramTokens = paramsOrdered.map(
    ({ key, val }) => `;${key}=${typeof val === "string" ? sfString(val) : String(val)}`,
  );

  return {
    label: sigLabel,
    keyid,
    tag: typeof rawTag === "string" ? rawTag : null,
    alg: typeof rawAlg === "string" ? rawAlg : null,
    created,
    expires: typeof rawExpires === "number" ? rawExpires : null,
    components,
    covered: components.map((c) => c.name),
    canonicalSigParams: `(${compTokens.join(" ")})${paramTokens.join("")}`,
  };
}

function parseSignatureBytesDictionary(rawSignature: string): Map<string, Uint8Array> {
  const result = new Map<string, Uint8Array>();
  for (const member of splitTopLevelDictionaryMembers(rawSignature).slice(0, MAX_CANDIDATE_SIGNATURES)) {
    const m = /^([a-z_*][a-z0-9_.*-]*)\s*=\s*:([A-Za-z0-9+/=]+):\s*$/.exec(member);
    if (!m?.[1] || !m[2]) continue;
    try {
      const b64 = m[2];
      const buf = Buffer.from(b64, "base64");
      if (buf.length > 0 && buf.toString("base64") === b64) {
        result.set(m[1], new Uint8Array(buf));
      }
    } catch {
      continue;
    }
  }
  return result;
}

function extractDictStringMember(rawHeader: string, memberKey: string): string | null {
  for (const part of splitTopLevelDictionaryMembers(rawHeader)) {
    const m = /^([a-zA-Z0-9_.*-]+)=\s*("(?:[^"\\]|\\.)*")(?:\s*;.*)?$/.exec(part);
    if (m?.[1] === memberKey && m[2]) {
      return m[2];
    }
  }
  return null;
}

function signatureDigest(principalId: string, signatureBytes: Uint8Array) {
  return createHash("sha256").update(principalId).update("\0").update(signatureBytes).digest("hex");
}

export async function verifyHttpSignature(params: {
  bundle: AgentBouncerPolicyBundle;
  payload: VerifyPayloadOptions;
  replayStore: AgentBouncerReplayStore;
  ucpResolver?: UcpDynamicProviderResolver;
}): Promise<HttpSignatureResult> {
  const { bundle, payload, replayStore, ucpResolver } = params;

  const headers = new Headers(payload.headers);
  const signature = payload.signature ?? headers.get("signature");
  const signatureInput = payload.signatureInput ?? headers.get("signature-input");
  const rawSignatureAgent = payload.signatureAgent ?? headers.get("signature-agent");
  const rawUcpAgent = headers.get("ucp-agent");

  const wbaAgent = normalizeSignatureAgent(rawSignatureAgent);
  const ucpProfileUrl = parseUcpAgentHeader(rawUcpAgent);
  const ucpOrigin = ucpProfileUrl ? canonicalUcpOrigin(ucpProfileUrl) : null;
  const ucpNormalizedAgent = ucpProfileUrl ? normalizeSignatureAgent(ucpProfileUrl) : null;

  const method = (payload.method ?? "GET").toUpperCase();

  if (!signature && !signatureInput) {
    return { status: "absent" };
  }

  if (!signature || !signatureInput) {
    return {
      status: "invalid",
      reason: "incomplete_signature",
      detail: "Both Signature and Signature-Input are required.",
      checks: { signature: "invalid" },
      signatureAgent: wbaAgent ?? ucpOrigin,
      keyid: null,
      tag: null,
    };
  }

  const inputMembers = splitTopLevelDictionaryMembers(signatureInput).slice(0, MAX_CANDIDATE_SIGNATURES);
  const parsedEntries: ParsedSignatureEntry[] = [];
  for (const member of inputMembers) {
    const parsed = parseSingleSignatureInputMember(member);
    if (parsed) parsedEntries.push(parsed);
  }

  if (parsedEntries.length === 0 || parsedEntries.length !== inputMembers.length) {
    return {
      status: "invalid",
      reason: "malformed_signature_input",
      detail: "Signature-Input does not match the supported signature profile.",
      checks: {
        signature: "invalid",
        timestamp: "invalid",
        replay: "unknown",
        provider: "unknown",
        projectKey: "unknown",
        policy: "blocked",
      },
      signatureAgent: wbaAgent ?? ucpOrigin,
      keyid: null,
      tag: null,
    };
  }

  const sigBytesMap = parseSignatureBytesDictionary(signature);

  // Prioritize entries matching expectedTag or UCP when UCP-Agent is present
  const orderedEntries = [...parsedEntries].sort((a, b) => {
    if (payload.expectedTag) {
      const aExp = a.tag === payload.expectedTag ? 1 : 0;
      const bExp = b.tag === payload.expectedTag ? 1 : 0;
      if (aExp !== bExp) return bExp - aExp;
    }
    if (ucpProfileUrl) {
      const aUcp = a.label === "sig-ucp" || (a.tag !== null && SUPPORTED_UCP_TAGS.has(a.tag)) ? 1 : 0;
      const bUcp = b.label === "sig-ucp" || (b.tag !== null && SUPPORTED_UCP_TAGS.has(b.tag)) ? 1 : 0;
      if (aUcp !== bUcp) return bUcp - aUcp;
    }
    return 0;
  });

  let lastFailure: HttpSignatureResult | null = null;

  for (const entry of orderedEntries) {
    const outcome = await verifySingleEntry({
      entry,
      sigBytes: sigBytesMap.get(entry.label) ?? null,
      bundle,
      payload,
      headers,
      method,
      wbaAgent,
      ucpProfileUrl,
      ucpOrigin,
      ucpNormalizedAgent,
      replayStore,
      ucpResolver,
    });

    if (outcome.status === "valid") {
      return outcome;
    }
    const isNonSpoofing = (r: HttpSignatureResult | null) =>
      r?.status === "invalid" && (r.reason === "unknown_keyid" || r.reason === "unsupported_tag");
    if (!lastFailure || (isNonSpoofing(lastFailure) && !isNonSpoofing(outcome))) {
      lastFailure = outcome;
    }
  }

  return (
    lastFailure ?? {
      status: "invalid",
      reason: "bad_signature",
      detail: "Signature verification failed.",
      checks: { signature: "invalid", policy: "blocked" },
    }
  );
}

async function verifySingleEntry(params: {
  entry: ParsedSignatureEntry;
  sigBytes: Uint8Array | null;
  bundle: AgentBouncerPolicyBundle;
  payload: VerifyPayloadOptions;
  headers: Headers;
  method: string;
  wbaAgent: string | null;
  ucpProfileUrl: string | null;
  ucpOrigin: string | null;
  ucpNormalizedAgent: string | null;
  replayStore: AgentBouncerReplayStore;
  ucpResolver?: UcpDynamicProviderResolver;
}): Promise<HttpSignatureResult> {
  const {
    entry,
    sigBytes,
    bundle,
    payload,
    headers,
    method,
    wbaAgent,
    ucpProfileUrl,
    ucpOrigin,
    ucpNormalizedAgent,
    replayStore,
    ucpResolver,
  } = params;

  const { keyid, created, covered } = entry;
  const isUcpCandidate =
    Boolean(ucpProfileUrl) &&
    (entry.label === "sig-ucp" ||
      (entry.tag !== null && SUPPORTED_UCP_TAGS.has(entry.tag)) ||
      (entry.tag === null && !wbaAgent));

  const effectiveAgent = isUcpCandidate ? (ucpOrigin ?? ucpNormalizedAgent) : (wbaAgent ?? ucpOrigin);
  const effectiveTag = entry.tag ?? (isUcpCandidate ? "ucp-rest-request" : null);

  const failure = (reason: string, detail: string, checks: Record<string, string>): HttpSignatureResult => ({
    status: "invalid",
    reason,
    detail,
    checks,
    signatureAgent: effectiveAgent,
    keyid,
    tag: effectiveTag,
  });

  if (!effectiveAgent) {
    return failure("signature_agent_required", "Signature-Agent or UCP-Agent header is required.", {
      signature: "invalid",
      timestamp: "unknown",
      replay: "unknown",
      provider: "unknown",
      projectKey: "unknown",
      policy: "blocked",
    });
  }

  // Web Bot Auth strictly requires `expires`; UCP allows `created` alone (with 300s max age window)
  if (!isUcpCandidate && entry.expires === null) {
    return failure("malformed_signature_input", "Signature-Input does not match the supported signature profile.", {
      signature: "invalid",
      timestamp: "invalid",
      replay: "unknown",
      provider: "unknown",
      projectKey: "unknown",
      policy: "blocked",
    });
  }

  const expires = entry.expires ?? created + MAX_WINDOW_SECONDS;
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

  const projectKey = !isUcpCandidate
    ? (bundle.projectKeys.find(
        (candidate) =>
          candidate.kid === keyid && normalizeSignatureAgent(candidate.signatureAgent) === wbaAgent,
      ) ?? null)
    : null;

  let provider: AgentBouncerPolicyBundle["providers"][number] | null = null;
  let providerKey: AgentBouncerPolicyBundle["providers"][number]["keys"][number] | null = null;

  if (!projectKey) {
    const candidateAgents = new Set<string>();
    if (isUcpCandidate) {
      if (ucpOrigin) candidateAgents.add(ucpOrigin);
      if (ucpNormalizedAgent) candidateAgents.add(ucpNormalizedAgent);
    } else if (wbaAgent) {
      candidateAgents.add(wbaAgent);
    }

    provider =
      bundle.providers.find((cand) => {
        const normCand = normalizeSignatureAgent(cand.signatureAgent);
        const candOrigin = normCand ? canonicalUcpOrigin(normCand) : null;
        const agentMatches =
          (normCand !== null && candidateAgents.has(normCand)) ||
          (isUcpCandidate && candOrigin !== null && candidateAgents.has(candOrigin));
        return agentMatches && cand.keys.some((k) => k.kid === keyid);
      }) ?? null;

    providerKey = provider?.keys.find((key) => key.kid === keyid) ?? null;

    // Dynamic UCP-Agent fallback (for Google ucp.goog or allowlisted UCP profiles)
    if (!providerKey && isUcpCandidate && ucpProfileUrl && ucpResolver?.isEnabled()) {
      const resolvedUcpProvider = await ucpResolver.resolveProvider(ucpProfileUrl, keyid);
      const matchedKey = resolvedUcpProvider?.keys.find((k) => k.kid === keyid) ?? null;
      if (resolvedUcpProvider && matchedKey) {
        provider = resolvedUcpProvider;
        providerKey = matchedKey;
      }
    }
  }

  if (!projectKey && !providerKey) {
    const mismatchedProjectKey = !isUcpCandidate
      ? (bundle.projectKeys.find((candidate) => candidate.kid === keyid) ?? null)
      : null;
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

  if (!sigBytes) {
    return failure("bad_signature", "Signature verification failed.", {
      signature: "invalid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  const resolvedJwk = (projectKey ? projectKey.publicJwk : providerKey!.jwk) as Record<string, unknown>;

  try {
    const verifyHeaders = new Headers(headers);
    if (payload.bodyDigest) {
      verifyHeaders.set("content-digest", payload.bodyDigest);
    }
    if (payload.signatureAgent && !verifyHeaders.has("signature-agent")) {
      verifyHeaders.set("signature-agent", payload.signatureAgent);
    }

    const derived = deriveRfc9421Components(payload.url, method);
    const baseLines: string[] = [];

    for (const { name, dictKey } of entry.components) {
      if (name.startsWith("@")) {
        const derivedVal = derived[name];
        if (derivedVal === undefined) {
          throw new Error("unsupported_derived_component");
        }
        baseLines.push(`${sfString(name)}: ${derivedVal}`);
      } else if (dictKey !== null) {
        const rawHdr = verifyHeaders.get(name);
        const memberVal = rawHdr ? extractDictStringMember(rawHdr, dictKey) : null;
        if (!memberVal) {
          throw new Error("missing_dict_member");
        }
        baseLines.push(`${sfString(name)};key=${sfString(dictKey)}: ${memberVal}`);
      } else {
        const rawHdr = verifyHeaders.get(name);
        if (rawHdr === null) {
          throw new Error("missing_covered_header");
        }
        baseLines.push(`${sfString(name)}: ${rawHdr.replace(/^[ \t]+|[ \t]+$/g, "")}`);
      }
    }

    baseLines.push(`"@signature-params": ${entry.canonicalSigParams}`);
    const sigBaseBytes = new TextEncoder().encode(baseLines.join("\n"));

    const verifier = loadPublicJwkVerifier(resolvedJwk, entry.alg);
    if (!verifier.verify(sigBaseBytes, sigBytes)) {
      throw new Error("crypto_mismatch");
    }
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
  const requiresComputedBodyDigest =
    projectKey || isUcpCandidate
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
    : isUcpCandidate
      ? [
          "@method",
          "@authority",
          "@path",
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

  const tagAllowed = isUcpCandidate
    ? effectiveTag !== null && (SUPPORTED_UCP_TAGS.has(effectiveTag) || SUPPORTED_WBA_TAGS.has(effectiveTag))
    : effectiveTag !== null && SUPPORTED_WBA_TAGS.has(effectiveTag);

  if (!tagAllowed || !effectiveTag) {
    return failure("unsupported_tag", "Signature tag is missing or unsupported.", {
      signature: "valid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  if (payload.expectedTag && effectiveTag !== payload.expectedTag) {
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
    signatureDigest(`jwk:${effectiveAgent}:${keyid}`, sigBytes),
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

  let protocol: "web-bot-auth" | "google_ucp" | "ucp" = "web-bot-auth";
  if (isUcpCandidate) {
    let isGoogle = false;
    try {
      isGoogle = ucpProfileUrl ? isGoogleUcpHost(new URL(ucpProfileUrl).hostname) : false;
    } catch {
      isGoogle = false;
    }
    protocol = isGoogle ? "google_ucp" : "ucp";
  }

  return {
    status: "valid",
    protocol,
    provider,
    projectKey,
    signatureAgent: effectiveAgent,
    ucpProfileUrl,
    keyid,
    tag: effectiveTag,
    contentDigest: payload.bodyDigest ?? null,
    contentDigestCovered: covered.includes("content-digest") && Boolean(payload.bodyDigest),
    created,
    expires,
  };
}