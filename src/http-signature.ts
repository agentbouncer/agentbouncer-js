// SDK/src/http-signature.ts
import { createHash } from "node:crypto";
import { decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import { getCompiledBundleIndex, normalizeCanonicalAgentUrl, type CompiledBundleIndex } from "./bundle-index.js";
import { PublicJwkSchema } from "./contracts.js";
import { computeJwkThumbprintSync, deriveRfc9421Components, loadPublicJwkVerifier, sfString } from "./jwk-crypto.js";
import type { AgentBouncerReplayStore } from "./replay-store.js";
import type { UcpDynamicProviderResolver, VerifyPayloadOptions } from "./types.js";
import { canonicalUcpOrigin, isGoogleUcpHost, parseUcpAgentHeader } from "./ucp-resolver.js";

const DEFAULT_MAX_WINDOW_SECONDS = 300;
const VISA_TAP_MAX_WINDOW_SECONDS = 480;
const CLOCK_SKEW_SECONDS = 30;
const MAX_CANDIDATE_SIGNATURES = 5;

const SUPPORTED_WBA_TAGS = new Set(["web-bot-auth", "wimse-http-sig", "aauth"]);
const SUPPORTED_PAYMENT_AGENT_TAGS = new Set([
  "agent-browser-auth",
  "agent-payer-auth",
  "agent-pay-auth",
]);
const SUPPORTED_UCP_TAGS = new Set(["ucp-rest-request", "ucp", "ucp-webhook", "ucp-order-webhook"]);

export type SignatureSubProtocol =
  | "web-bot-auth"
  | "google_ucp"
  | "ucp"
  | "visa_tap"
  | "mastercard_agent_pay"
  | "wimse"
  | "aauth";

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
      subProtocol: SignatureSubProtocol;
      provider: AgentBouncerPolicyBundle["providers"][number] | null;
      projectKey: AgentBouncerPolicyBundle["projectKeys"][number] | null;
      signatureAgent: string;
      ucpProfileUrl?: string | null;
      keyid: string;
      jwkThumbprint: string;
      tag: string;
      nonce: string | null;
      contentDigest: string | null;
      contentDigestCovered: boolean;
      created: number;
      expires: number;
      rawSignatureInput: string;
      signatureSha256: string;
      resolvedViaStatelessPassport?: boolean;
    };

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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
  nonce: string | null;
  created: number;
  expires: number | null;
  components: Array<{ name: string; dictKey: string | null }>;
  covered: string[];
  canonicalSigParams: string;
  rawMember: string;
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
  const rawNonce = paramsMap.get("nonce");
  const created = paramsMap.get("created");
  const rawExpires = paramsMap.get("expires");

  if (
    typeof keyid !== "string" ||
    !keyid ||
    (rawTag !== undefined && typeof rawTag !== "string") ||
    (rawNonce !== undefined && (typeof rawNonce !== "string" || rawNonce.length > 256)) ||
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
    nonce: typeof rawNonce === "string" && rawNonce.trim() ? rawNonce.trim() : null,
    created,
    expires: typeof rawExpires === "number" ? rawExpires : null,
    components,
    covered: components.map((c) => c.name),
    canonicalSigParams: `(${compTokens.join(" ")})${paramTokens.join("")}`,
    rawMember: trimmed,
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

function signatureDigest(principalId: string, signatureBytes: Uint8Array, nonce: string | null) {
  const h = createHash("sha256").update(principalId).update("\0").update(signatureBytes);
  if (nonce) {
    h.update("\0").update(nonce);
  }
  return h.digest("hex");
}

const FORBIDDEN_STATELESS_PASSPORT_TYPS = new Set([
  "agent-intent-mandate+jwt",
  "verifiable-intent+jwt",
  "verifiable-intent+sd-jwt",
  "txn-token+jwt",
  "transaction-token+jwt",
  "secevent+jwt",
  "agentbouncer-policy-bundle+jws",
  "agentbouncer-threat-delta+jws",
  "agentbouncer-receipt+jws",
]);

async function tryResolveStatelessPassportKey(params: {
  headers: Headers;
  compiledIndex: CompiledBundleIndex;
  expectedAgent: string;
  requiredKid: string;
  expectedHost: string;
}): Promise<{
  provider: AgentBouncerPolicyBundle["providers"][number];
  jwk: Record<string, unknown>;
  jwkThumbprint: string;
} | null> {
  const { headers, compiledIndex, expectedAgent, requiredKid, expectedHost } = params;
  const rawPassport = headers.get("agent-passport") ?? headers.get("sec-agent-passport");
  if (!rawPassport) return null;

  const token = rawPassport.trim().replace(/^Bearer\s+/i, "");
  if (!token || token.length > 16_384) return null;

  let issuerName: string;
  try {
    const header = decodeProtectedHeader(token);
    const normTyp =
      typeof header.typ === "string" ? header.typ.trim().toLowerCase().replace(/^application\//, "") : null;
    if (normTyp && FORBIDDEN_STATELESS_PASSPORT_TYPS.has(normTyp)) {
      return null;
    }
    const decoded = decodeJwt(token);
    if (typeof decoded.iss !== "string" || !decoded.iss) return null;
    if (isRecord(decoded.constraints) && decoded.passport_scheme === undefined) return null;
    issuerName = decoded.iss;
  } catch {
    return null;
  }

  const trusted = compiledIndex.getPassportIssuer(issuerName);
  if (!trusted || Date.parse(trusted.issuerConfig.keysValidUntil) <= Date.now()) {
    return null;
  }

  try {
    const { payload } = await jwtVerify(token, trusted.jwksResolver, {
      issuer: trusted.issuerConfig.issuer,
      algorithms: trusted.issuerConfig.algorithms,
      requiredClaims: ["iss", "sub", "exp"],
      clockTolerance: 30,
    });

    if (payload.aud) {
      const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
      const okAud = auds.some(
        (a) =>
          typeof a === "string" &&
          (a === "*" || a.toLowerCase() === expectedHost || a.toLowerCase() === `https://${expectedHost}`),
      );
      if (!okAud) return null;
    }

    if (typeof payload.sig_agent === "string") {
      const normPassportAgent = normalizeCanonicalAgentUrl(payload.sig_agent);
      if (!normPassportAgent || normPassportAgent !== expectedAgent) {
        return null;
      }
    }

    const cnf = isRecord(payload.cnf) ? payload.cnf : null;
    if (!cnf || !isRecord(cnf.jwk)) return null;

    const parsedJwk = PublicJwkSchema.safeParse(cnf.jwk);
    if (!parsedJwk.success) return null;

    const jwkObj = parsedJwk.data as unknown as Record<string, unknown>;
    const thumbprint = computeJwkThumbprintSync(jwkObj);
    const cnfKid = typeof cnf.jwk.kid === "string" && cnf.jwk.kid.trim() ? cnf.jwk.kid.trim() : thumbprint;

    if (cnfKid !== requiredKid && thumbprint !== requiredKid) {
      return null;
    }

    if (typeof cnf.jkt === "string" && cnf.jkt !== thumbprint) {
      return null;
    }

    const fallbackScheme = trusted.issuerConfig.schemes[0];
    if (!fallbackScheme) return null;

    const anchorId = typeof payload.anchor_id === "string" ? payload.anchor_id : null;
    const sanction = compiledIndex.getPrincipalSanction(anchorId);
    const isBlockedSanction = sanction?.action === "BLOCK";

    const rawScore = typeof payload.score === "number" ? Math.max(0, Math.min(100, Math.round(payload.score))) : 75;
    const rawAbuse = sanction ? sanction.abuseScore : typeof payload.abuse_score === "number" ? payload.abuse_score : 0;
    const rawTier =
      payload.tier === "TIER_1" || payload.tier === "TIER_2" || payload.tier === "TIER_3"
        ? payload.tier
        : rawScore >= 70
          ? "TIER_2"
          : "TIER_3";
    const sybil =
      payload.sybil_resistance === "HIGH" ||
      payload.sybil_resistance === "MEDIUM" ||
      payload.sybil_resistance === "LOW"
        ? payload.sybil_resistance
        : rawTier === "TIER_2"
          ? "MEDIUM"
          : "LOW";

    const scheme =
      typeof payload.passport_scheme === "string" && trusted.issuerConfig.schemes.includes(payload.passport_scheme)
        ? payload.passport_scheme
        : fallbackScheme;

    const subStr = typeof payload.sub === "string" ? payload.sub : `stateless:${expectedAgent}`;
    const slug =
      subStr.replace(/^provider:/, "").replace(/[^a-z0-9-]+/gi, "-").toLowerCase().slice(0, 120) || "stateless-agent";

    const provider: AgentBouncerPolicyBundle["providers"][number] = {
      id: `stateless:${subStr}`.slice(0, 200),
      slug,
      name: typeof payload.agent_name === "string" ? payload.agent_name.slice(0, 200) : slug,
      kind: "STATELESS_PASSPORT_AGENT",
      tier: sanction ? "UNKNOWN" : rawTier,
      status: isBlockedSanction ? "BANNED" : sanction ? "SUSPENDED" : "VERIFIED",
      isTrusted: !sanction && (rawTier === "TIER_1" || rawTier === "TIER_2"),
      isMultiTenant: payload.is_multi_tenant === true,
      sybilResistance: sybil,
      domainAgeDays:
        typeof payload.domain_age_days === "number" ? Math.max(0, Math.trunc(payload.domain_age_days)) : null,
      trustScore: sanction ? 0 : rawScore,
      abuseScore: rawAbuse,
      identityConfidence: rawScore,
      securityPosture: 80,
      signatureAgent: expectedAgent,
      keys: [
        {
          kid: requiredKid,
          jwk: parsedJwk.data,
          alg: parsedJwk.data.alg ?? (parsedJwk.data.kty === "OKP" ? "EdDSA" : "ES256"),
          notBefore: null,
          expiresAt: typeof payload.exp === "number" ? new Date(payload.exp * 1000).toISOString() : null,
        },
      ],
      passports: [
        {
          scheme,
          assertionType: "STATELESS_CNF_JWK_PASSPORT",
          issuer: trusted.issuerConfig.issuer,
          status: sanction ? "SUSPENDED" : "ACTIVE",
          subject: subStr,
          humanId: typeof payload.human_id === "string" ? payload.human_id : null,
          score: sanction ? 0 : rawScore,
          expiresAt: typeof payload.exp === "number" ? new Date(payload.exp * 1000).toISOString() : null,
          claims: {
            popBound: true,
            ...(anchorId ? { anchorId } : {}),
          },
        },
      ],
    };

    return { provider, jwk: jwkObj, jwkThumbprint: thumbprint };
  } catch {
    return null;
  }
}

export async function verifyHttpSignature(params: {
  bundle: AgentBouncerPolicyBundle;
  payload: VerifyPayloadOptions;
  replayStore: AgentBouncerReplayStore;
  ucpResolver?: UcpDynamicProviderResolver;
}): Promise<HttpSignatureResult> {
  const { bundle, payload, replayStore, ucpResolver } = params;
  const compiledIndex = getCompiledBundleIndex(bundle);

  const headers = new Headers(payload.headers);
  const signature = payload.signature ?? headers.get("signature");
  const signatureInput = payload.signatureInput ?? headers.get("signature-input");
  const rawSignatureAgent = payload.signatureAgent ?? headers.get("signature-agent");
  const rawUcpAgent = headers.get("ucp-agent");

  const wbaAgent = normalizeCanonicalAgentUrl(rawSignatureAgent);
  const ucpProfileUrl = parseUcpAgentHeader(rawUcpAgent);
  const ucpOrigin = ucpProfileUrl ? canonicalUcpOrigin(ucpProfileUrl) : null;
  const ucpNormalizedAgent = ucpProfileUrl ? normalizeCanonicalAgentUrl(ucpProfileUrl) : null;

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
      compiledIndex,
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
  compiledIndex: CompiledBundleIndex;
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
    compiledIndex,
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

  const isPaymentAgentTag = entry.tag !== null && SUPPORTED_PAYMENT_AGENT_TAGS.has(entry.tag);
  const isVisaTap = entry.tag === "agent-browser-auth" || entry.tag === "agent-payer-auth";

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

  if (compiledIndex.isKeyRevoked(effectiveAgent, keyid)) {
    return failure("key_revoked", "Signing key has been revoked.", {
      signature: "unknown",
      timestamp: "unknown",
      replay: "unknown",
      provider: "blocked",
      policy: "blocked",
    });
  }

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

  const maxWindowSeconds = isVisaTap ? VISA_TAP_MAX_WINDOW_SECONDS : DEFAULT_MAX_WINDOW_SECONDS;
  const expires = entry.expires ?? created + DEFAULT_MAX_WINDOW_SECONDS;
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

  if (expires - created > maxWindowSeconds) {
    return failure("window_too_long", `Signature validity window exceeds ${maxWindowSeconds} seconds.`, {
      signature: "unknown",
      timestamp: "window_too_long",
      replay: "unknown",
      provider: "unknown",
      policy: "blocked",
    });
  }

  const indexedProjectKey = !isUcpCandidate ? compiledIndex.findProjectKey(wbaAgent, keyid) : null;
  const projectKey = indexedProjectKey?.projectKey ?? null;

  let provider: AgentBouncerPolicyBundle["providers"][number] | null = null;
  let providerKey: AgentBouncerPolicyBundle["providers"][number]["keys"][number] | null = null;
  let cachedVerifierGetter: ((alg?: string | null) => ReturnType<typeof loadPublicJwkVerifier>) | null =
    indexedProjectKey?.getVerifier ?? null;
  let resolvedThumbprint: string | null = indexedProjectKey?.jwkThumbprint ?? null;
  let resolvedViaStatelessPassport = false;

  if (!projectKey) {
    const candidateAgents: string[] = [];
    if (isUcpCandidate) {
      if (ucpOrigin) candidateAgents.push(ucpOrigin);
      if (ucpNormalizedAgent && ucpNormalizedAgent !== ucpOrigin) candidateAgents.push(ucpNormalizedAgent);
    } else if (wbaAgent) {
      candidateAgents.push(wbaAgent);
    }

    const indexedProvider = compiledIndex.findProviderKey(candidateAgents, keyid, isUcpCandidate);
    if (indexedProvider) {
      provider = indexedProvider.provider;
      providerKey = indexedProvider.key;
      cachedVerifierGetter = indexedProvider.getVerifier;
      resolvedThumbprint = indexedProvider.jwkThumbprint;
    }

    if (!providerKey && isUcpCandidate && ucpProfileUrl && ucpResolver?.isEnabled()) {
      const resolvedUcpProvider = await ucpResolver.resolveProvider(ucpProfileUrl, keyid);
      const matchedKey = resolvedUcpProvider?.keys.find((k) => k.kid === keyid) ?? null;
      if (resolvedUcpProvider && matchedKey) {
        provider = resolvedUcpProvider;
        providerKey = matchedKey;
        const jwkRec = matchedKey.jwk as unknown as Record<string, unknown>;
        resolvedThumbprint = computeJwkThumbprintSync(jwkRec);
        cachedVerifierGetter = (alg) => loadPublicJwkVerifier(jwkRec, alg);
      }
    }

    if (!providerKey && wbaAgent) {
      const expectedHost = new URL(payload.url).host.toLowerCase();
      const stateless = await tryResolveStatelessPassportKey({
        headers,
        compiledIndex,
        expectedAgent: wbaAgent,
        requiredKid: keyid,
        expectedHost,
      });
      if (stateless) {
        provider = stateless.provider;
        providerKey = stateless.provider.keys[0] ?? null;
        resolvedThumbprint = stateless.jwkThumbprint;
        cachedVerifierGetter = (alg) => loadPublicJwkVerifier(stateless.jwk, alg);
        resolvedViaStatelessPassport = true;
      }
    }
  }

  if (!projectKey && !providerKey) {
    const mismatchedProjectKey = !isUcpCandidate ? compiledIndex.findAnyProjectKeyByKid(keyid) : null;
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

  if (!sigBytes || !cachedVerifierGetter || !resolvedThumbprint) {
    return failure("bad_signature", "Signature verification failed.", {
      signature: "invalid",
      timestamp: "valid",
      replay: "unknown",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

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

    const verifier = cachedVerifierGetter(entry.alg);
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
    projectKey || isUcpCandidate || entry.tag === "agent-payer-auth" || entry.tag === "agent-pay-auth"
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
      : isPaymentAgentTag
        ? [
            "@authority",
            ...(covered.includes("@path") || covered.includes("@request-target") ? [] : ["@path"]),
            ...(requiresComputedBodyDigest ? ["content-digest"] : []),
          ]
        : [
            "@authority",
            "signature-agent",
            ...(requiresComputedBodyDigest ? ["content-digest"] : []),
          ];

  const missingComponents = requiredComponents.filter((component) => {
    if (component === "@path" && covered.includes("@request-target")) return false;
    return !covered.includes(component);
  });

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
    : effectiveTag !== null &&
      (SUPPORTED_WBA_TAGS.has(effectiveTag) || SUPPORTED_PAYMENT_AGENT_TAGS.has(effectiveTag));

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
    signatureDigest(`jwk:${effectiveAgent}:${keyid}`, sigBytes, entry.nonce),
    new Date((expires + CLOCK_SKEW_SECONDS) * 1000),
  );

  if (!replayAccepted) {
    return failure("replay_detected", "This signature or nonce has already been used.", {
      signature: "valid",
      timestamp: "valid",
      replay: "detected",
      provider: provider ? "known" : "unknown",
      projectKey: projectKey ? "known" : "unknown",
      policy: "blocked",
    });
  }

  let protocol: "web-bot-auth" | "google_ucp" | "ucp" = "web-bot-auth";
  let subProtocol: SignatureSubProtocol = "web-bot-auth";

  if (isUcpCandidate) {
    let isGoogle = false;
    try {
      isGoogle = ucpProfileUrl ? isGoogleUcpHost(new URL(ucpProfileUrl).hostname) : false;
    } catch {
      isGoogle = false;
    }
    protocol = isGoogle ? "google_ucp" : "ucp";
    subProtocol = protocol;
  } else if (isVisaTap) {
    subProtocol = "visa_tap";
  } else if (effectiveTag === "agent-pay-auth") {
    subProtocol = "mastercard_agent_pay";
  } else if (effectiveTag === "wimse-http-sig") {
    subProtocol = "wimse";
  } else if (effectiveTag === "aauth") {
    subProtocol = "aauth";
  }

  const signatureSha256 = createHash("sha256").update(sigBytes).digest("hex");

  return {
    status: "valid",
    protocol,
    subProtocol,
    provider,
    projectKey,
    signatureAgent: effectiveAgent,
    ucpProfileUrl,
    keyid,
    jwkThumbprint: resolvedThumbprint,
    tag: effectiveTag,
    nonce: entry.nonce,
    contentDigest: payload.bodyDigest ?? null,
    contentDigestCovered: covered.includes("content-digest") && Boolean(payload.bodyDigest),
    created,
    expires,
    rawSignatureInput: `${entry.label}=${entry.canonicalSigParams}`,
    signatureSha256,
    resolvedViaStatelessPassport,
  };
}