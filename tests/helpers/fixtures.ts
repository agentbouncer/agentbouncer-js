//tests/helpers/fixtures.ts
import { generateKeyPairSync } from "node:crypto";
import { CompactSign, SignJWT, importJWK } from "jose";
import type { JWK } from "jose";
import type { z } from "zod";
import { BundleSchema, type PolicyBundle } from "../../src/contracts.js";

export type Ed25519PublicJwk = {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
};

export type Es256PublicJwk = {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  alg: "ES256";
};

export type TestKeyPair<
  TPublic extends Ed25519PublicJwk | Es256PublicJwk = Ed25519PublicJwk | Es256PublicJwk,
> = {
  kid: string;
  publicJwk: TPublic;
  privateJwk: JWK & Record<string, unknown>;
};

export function createEd25519KeyPair(kid: string): TestKeyPair<Ed25519PublicJwk> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });

  return {
    kid,
    publicJwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: String(pub.x),
      kid,
    },
    privateJwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: String(priv.x),
      d: String(priv.d),
      kid,
    },
  };
}

export function createEs256KeyPair(kid: string): TestKeyPair<Es256PublicJwk> {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });

  return {
    kid,
    publicJwk: {
      kty: "EC",
      crv: "P-256",
      x: String(pub.x),
      y: String(pub.y),
      kid,
      alg: "ES256",
    },
    privateJwk: {
      kty: "EC",
      crv: "P-256",
      x: String(priv.x),
      y: String(priv.y),
      d: String(priv.d),
      kid,
      alg: "ES256",
    },
  };
}

export type BundleInput = z.input<typeof BundleSchema>;

export function buildTestBundle(overrides: Partial<BundleInput> = {}): PolicyBundle {
  const now = Date.now();
  const projectId = overrides.projectId ?? "proj_test_1";

  const base: BundleInput = {
    schemaVersion: 2,
    issuer: "https://control.agentbouncer.test",
    bundleId: "bnd_001",
    projectId,
    bundleSequence: "1",
    registryRevision: "1",
    generatedAt: new Date(now - 5_000).toISOString(),
    refreshAfter: new Date(now + 60_000).toISOString(),
    offlineUntil: new Date(now + 3_600_000).toISOString(),
    project: {
      id: projectId,
      policyMode: "CUSTOM",
      policyConfig: {
        version: 2,
        defaultEffect: "DENY",
        rules: [
          {
            id: "allow-signed",
            name: "Allow verified agents",
            effect: "ALLOW",
            actions: ["*"],
            tools: ["*"],
            credential: "signature",
          },
        ],
      },
    },
    oauthIssuers: [],
    passportIssuers: [],
    projectKeys: [],
    providers: [],
  };

  return BundleSchema.parse({
    ...base,
    ...overrides,
    project: {
      ...base.project,
      ...overrides.project,
    },
  });
}

export async function signTestBundle(
  bundle: unknown,
  bundleKey: TestKeyPair,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const signingKey = await importJWK(bundleKey.privateJwk, "EdDSA");

  return await new CompactSign(new TextEncoder().encode(JSON.stringify(bundle)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "agentbouncer-policy-bundle+jws",
      kid: bundleKey.kid,
      ...headerOverrides,
    })
    .sign(signingKey);
}

export async function mintJwt(params: {
  key: TestKeyPair;
  alg?: "ES256" | "EdDSA";
  typ?: string;
  claims: Record<string, unknown>;
  expiresInSeconds?: number;
}): Promise<string> {
  const alg = params.alg ?? "ES256";
  const signingKey = await importJWK(params.key.privateJwk, alg);
  const nowSec = Math.floor(Date.now() / 1000);

  const jwt = new SignJWT(params.claims)
    .setProtectedHeader({
      alg,
      kid: params.key.kid,
      ...(params.typ ? { typ: params.typ } : {}),
    })
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + (params.expiresInSeconds ?? 300));

  return await jwt.sign(signingKey);
}