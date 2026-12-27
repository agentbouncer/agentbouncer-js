// SDK/src/local-oauth.ts
import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import type { AgentBouncerPolicyBundle } from "./bundle-types.js";
import type { AgentBouncerOAuthResult } from "./types.js";

function none(): AgentBouncerOAuthResult {
  return {
    status: "none",
    authenticated: false,
    sub: null,
    issuer: null,
    clientId: null,
    acr: null,
    amr: [],
    authTime: null,
    actor: null,
    workloadType: null,
    scopes: [],
    error: null,
  };
}

const cache = new WeakMap<object, ReturnType<typeof createLocalJWKSet>>();

function parseScopes(payload: Record<string, unknown>) {
  const collected = new Set<string>();
  if (typeof payload.scope === "string") {
    for (const s of payload.scope.split(/\s+/).filter(Boolean)) collected.add(s);
  }
  if (typeof payload.scp === "string") {
    for (const s of payload.scp.split(/\s+/).filter(Boolean)) collected.add(s);
  }
  if (Array.isArray(payload.scp)) {
    for (const s of payload.scp) {
      if (typeof s === "string" && s) collected.add(s);
    }
  }
  if (Array.isArray(payload.roles)) {
    for (const r of payload.roles) {
      if (typeof r === "string" && r) collected.add(`role:${r}`);
    }
  }
  return Array.from(collected);
}

function parseActor(payload: Record<string, unknown>): AgentBouncerOAuthResult["actor"] {
  if (!payload.act || typeof payload.act !== "object" || Array.isArray(payload.act)) {
    return null;
  }

  const act = payload.act as Record<string, unknown>;
  const sub = typeof act.sub === "string" && act.sub.trim() ? act.sub.trim().slice(0, 300) : null;
  const clientId =
    typeof act.client_id === "string" && act.client_id.trim() ? act.client_id.trim().slice(0, 300) : null;

  if (!sub && !clientId) {
    return null;
  }

  return { sub: sub ?? clientId!, clientId };
}

function normalizeTyp(value: string | undefined): string | null {
  if (!value) return null;
  return value.trim().toLowerCase().replace(/^application\//, "");
}

function isCompatibleTokenType(configured: string, actualHeaderTyp: string | undefined): boolean {
  const expected = normalizeTyp(configured);
  if (!expected || expected === "*" || expected === "any") {
    return true;
  }

  const actual = normalizeTyp(actualHeaderTyp);
  if (expected === "at+jwt") {
    return actual === null || actual === "at+jwt" || actual === "jwt";
  }

  return actual === expected;
}

export async function verifyLocalOAuthToken(
  bundle: AgentBouncerPolicyBundle,
  rawToken: string | null,
): Promise<AgentBouncerOAuthResult> {
  if (!rawToken) {
    return none();
  }

  if (rawToken.length > 32_768) {
    return { ...none(), status: "malformed", error: "Token is too large" };
  }

  let issuerName: string;
  let headerTyp: string | undefined;

  try {
    const header = decodeProtectedHeader(rawToken);
    headerTyp = typeof header.typ === "string" ? header.typ : undefined;
    const decoded = decodeJwt(rawToken);
    if (typeof decoded.iss !== "string") {
      throw new Error("missing_issuer");
    }
    issuerName = decoded.iss;
  } catch {
    return { ...none(), status: "malformed", error: "Malformed JWT" };
  }

  const issuer = bundle.oauthIssuers.find((candidate) => candidate.issuer === issuerName);

  if (!issuer) {
    return { ...none(), status: "unknown_issuer", issuer: issuerName, error: "Issuer is not configured" };
  }

  if (Date.parse(issuer.keysValidUntil) <= Date.now()) {
    return { ...none(), status: "unavailable", issuer: issuerName, error: "Issuer key snapshot is too old" };
  }

  if (!isCompatibleTokenType(issuer.tokenType, headerTyp)) {
    return { ...none(), status: "invalid", issuer: issuer.issuer, error: "Unexpected JWT typ header" };
  }

  try {
    let resolver = cache.get(issuer);
    if (!resolver) {
      resolver = createLocalJWKSet(issuer.jwks as JSONWebKeySet);
      cache.set(issuer, resolver);
    }

    const { payload } = await jwtVerify(rawToken, resolver, {
      issuer: issuer.issuer,
      audience: issuer.audience,
      algorithms: issuer.algorithms,
      requiredClaims: ["iss", "aud", "exp", "sub"],
      clockTolerance: 30,
    });

    if (typeof payload.sub !== "string" || payload.sub.length === 0) {
      throw new Error("invalid_subject");
    }

    const scopes = parseScopes(payload);
    if (!issuer.requiredScopes.every((scope) => scopes.includes(scope))) {
      throw new Error("issuer_required_scopes_missing");
    }

    const clientId =
      typeof payload.client_id === "string"
        ? payload.client_id.slice(0, 300)
        : typeof payload.azp === "string"
          ? payload.azp.slice(0, 300)
          : typeof payload.appid === "string"
            ? payload.appid.slice(0, 300)
            : null;

    const workloadType: AgentBouncerOAuthResult["workloadType"] = payload.sub.startsWith("spiffe://")
      ? "spiffe"
      : payload.idtyp === "app" || (clientId !== null && payload.sub === clientId)
        ? "autonomous_app"
        : null;

const acr = typeof payload.acr === "string" && payload.acr.trim() ? payload.acr.trim().slice(0, 300) : null;
    const amr = Array.isArray(payload.amr)
      ? payload.amr.filter((item): item is string => typeof item === "string" && item.length > 0).slice(0, 20)
      : [];
    const authTime =
      typeof payload.auth_time === "number" && Number.isFinite(payload.auth_time)
        ? Math.trunc(payload.auth_time)
        : null;

    return {
      status: "valid",
      authenticated: true,
      sub: payload.sub,
      issuer: issuer.issuer,
      clientId,
      acr,
      amr,
      authTime,
      actor: parseActor(payload),
      workloadType,
      scopes,
      error: null,
    };
  } catch {
    return { ...none(), status: "invalid", issuer: issuer.issuer, error: "Access token validation failed" };
  }
}