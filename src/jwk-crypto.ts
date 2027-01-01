// SDK/src/jwk-crypto.ts
import {
  constants,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type JsonWebKey as NodeJsonWebKey,
} from "node:crypto";
import { AgentBouncerError } from "./errors.js";

export const SUPPORTED_JWS_ALGS = new Set([
  "EdDSA",
  "ES256",
  "ES384",
  "ES512",
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
]);

export type Ed25519JwkPair = {
  privateJwk: {
    kty: "OKP";
    crv: "Ed25519";
    alg: "EdDSA";
    use: "sig";
    x: string;
    d: string;
    kid: string;
  };
  publicJwk: {
    kty: "OKP";
    crv: "Ed25519";
    alg: "EdDSA";
    use: "sig";
    x: string;
    kid: string;
  };
};

export type Es256JwkPair = {
  privateJwk: {
    kty: "EC";
    crv: "P-256";
    alg: "ES256";
    use: "sig";
    x: string;
    y: string;
    d: string;
    kid: string;
  };
  publicJwk: {
    kty: "EC";
    crv: "P-256";
    alg: "ES256";
    use: "sig";
    x: string;
    y: string;
    kid: string;
  };
};

export function sfString(value: string): string {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new AgentBouncerError("Structured field string contains invalid ASCII characters.", {
        code: "invalid_header_parameter",
      });
    }
  }
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escaped}"`;
}

export function computeJwkThumbprintSync(jwk: Record<string, unknown>): string {
  const kty = jwk.kty;
  let canonical: string;

  if (kty === "OKP" && typeof jwk.crv === "string" && typeof jwk.x === "string") {
    canonical = JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  } else if (
    kty === "EC" &&
    typeof jwk.crv === "string" &&
    typeof jwk.x === "string" &&
    typeof jwk.y === "string"
  ) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  } else if (kty === "RSA" && typeof jwk.e === "string" && typeof jwk.n === "string") {
    canonical = JSON.stringify({ e: jwk.e, kty: "RSA", n: jwk.n });
  } else {
    throw new AgentBouncerError(`Unsupported JWK kty for thumbprint: ${String(kty)}`, {
      code: "unsupported_jwk",
    });
  }

  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

export function generateEd25519JwkPair(kid?: string): Ed25519JwkPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });
  const x = String(pub.x);
  const d = String(priv.d);
  const resolvedKid = kid?.trim() || computeJwkThumbprintSync({ kty: "OKP", crv: "Ed25519", x });

  const publicJwk: Ed25519JwkPair["publicJwk"] = {
    kty: "OKP",
    crv: "Ed25519",
    alg: "EdDSA",
    use: "sig",
    x,
    kid: resolvedKid,
  };

  return {
    publicJwk,
    privateJwk: { ...publicJwk, d },
  };
}

export function generateEs256JwkPair(kid?: string): Es256JwkPair {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });
  const x = String(pub.x);
  const y = String(pub.y);
  const d = String(priv.d);
  const thumbprint = computeJwkThumbprintSync({ kty: "EC", crv: "P-256", x, y });
  const resolvedKid = kid?.trim() || `agentbouncer-ucp-${thumbprint.slice(0, 16)}`;

  const publicJwk: Es256JwkPair["publicJwk"] = {
    kty: "EC",
    crv: "P-256",
    alg: "ES256",
    use: "sig",
    x,
    y,
    kid: resolvedKid,
  };

  return {
    publicJwk,
    privateJwk: { ...publicJwk, d },
  };
}

export function deriveRfc9421Components(url: string, method: string): Record<string, string> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch (cause) {
    throw new AgentBouncerError("Request URL must include http/https scheme and hostname.", {
      code: "invalid_request_url",
      cause,
    });
  }

  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if ((scheme !== "http" && scheme !== "https") || !parsed.hostname) {
    throw new AgentBouncerError("Request URL must include http/https scheme and hostname.", {
      code: "invalid_request_url",
    });
  }

  const host = parsed.hostname.toLowerCase();
  const rawPort = parsed.port;
  const isDefaultPort =
    !rawPort || (scheme === "http" && rawPort === "80") || (scheme === "https" && rawPort === "443");
  const authority = isDefaultPort ? host : `${host}:${rawPort}`;

  const path = parsed.pathname || "/";
  const query = parsed.search ? parsed.search : "?";
  const requestTarget = parsed.search ? `${path}${parsed.search}` : path;

  return {
    "@method": method.toUpperCase(),
    "@authority": authority,
    "@scheme": scheme,
    "@target-uri": `${scheme}://${authority}${requestTarget}`,
    "@request-target": requestTarget,
    "@path": path,
    "@query": query,
  };
}

export function loadPrivateJwkSigner(jwk: Record<string, unknown>): {
  algorithm: string;
  sign: (data: Uint8Array) => Uint8Array;
} {
  const kty = jwk.kty;
  const alg = typeof jwk.alg === "string" ? jwk.alg : undefined;

  if (kty === "OKP" && jwk.crv === "Ed25519") {
    if (alg !== undefined && alg !== "EdDSA" && alg !== "Ed25519" && alg !== "ed25519") {
      throw new AgentBouncerError(`Unsupported Ed25519 JWK alg: ${alg}`, {
        code: "unsupported_jwk_algorithm",
      });
    }
    if (typeof jwk.d !== "string" || !jwk.d || typeof jwk.x !== "string" || !jwk.x) {
      throw new AgentBouncerError("Private Ed25519 JWK must include 'd' and 'x'.", {
        code: "invalid_private_jwk",
      });
    }
    const keyObj = createPrivateKey({
      key: { kty: "OKP", crv: "Ed25519", x: jwk.x, d: jwk.d },
      format: "jwk",
    });
    const derivedPub = createPublicKey(keyObj).export({ format: "jwk" });
    if (derivedPub.x !== jwk.x) {
      throw new AgentBouncerError("Ed25519 JWK 'x' does not match private key 'd'.", {
        code: "invalid_private_jwk",
      });
    }
    return {
      algorithm: "ed25519",
      sign: (data) => new Uint8Array(cryptoSign(null, data, keyObj)),
    };
  }

  if (kty === "EC") {
    const crv = jwk.crv;
    if (
      typeof jwk.d !== "string" ||
      !jwk.d ||
      typeof jwk.x !== "string" ||
      !jwk.x ||
      typeof jwk.y !== "string" ||
      !jwk.y
    ) {
      throw new AgentBouncerError("Private EC JWK must include 'd', 'x', and 'y'.", {
        code: "invalid_private_jwk",
      });
    }

    let hashAlg: "sha256" | "sha384";
    let rfcAlg: string;
    if (crv === "P-256" && (alg === undefined || alg === "ES256" || alg === "ecdsa-p256-sha256")) {
      hashAlg = "sha256";
      rfcAlg = "ecdsa-p256-sha256";
    } else if (crv === "P-384" && (alg === undefined || alg === "ES384" || alg === "ecdsa-p384-sha384")) {
      hashAlg = "sha384";
      rfcAlg = "ecdsa-p384-sha384";
    } else {
      throw new AgentBouncerError(`Unsupported EC JWK curve/alg: ${String(crv)}/${String(alg)}`, {
        code: "unsupported_jwk_algorithm",
      });
    }

    const keyObj = createPrivateKey({
      key: { kty: "EC", crv: String(crv), x: jwk.x, y: jwk.y, d: jwk.d },
      format: "jwk",
    });

    return {
      algorithm: rfcAlg,
      sign: (data) =>
        new Uint8Array(cryptoSign(hashAlg, data, { key: keyObj, dsaEncoding: "ieee-p1363" })),
    };
  }

  if (kty === "RSA") {
    for (const field of ["n", "e", "d", "p", "q"] as const) {
      if (typeof jwk[field] !== "string" || !jwk[field]) {
        throw new AgentBouncerError(`Private RSA JWK must include '${field}'.`, {
          code: "invalid_private_jwk",
        });
      }
    }

    const rsaJwk: NodeJsonWebKey = {
      kty: "RSA",
      n: String(jwk.n),
      e: String(jwk.e),
      d: String(jwk.d),
      p: String(jwk.p),
      q: String(jwk.q),
      ...(typeof jwk.dp === "string" ? { dp: jwk.dp } : {}),
      ...(typeof jwk.dq === "string" ? { dq: jwk.dq } : {}),
      ...(typeof jwk.qi === "string" ? { qi: jwk.qi } : {}),
    };

    const keyObj = createPrivateKey({ key: rsaJwk, format: "jwk" });

    if (alg === undefined || alg === "PS512" || alg === "rsa-pss-sha512") {
      return {
        algorithm: "rsa-pss-sha512",
        sign: (data) =>
          new Uint8Array(
            cryptoSign("sha512", data, {
              key: keyObj,
              padding: constants.RSA_PKCS1_PSS_PADDING,
              saltLength: 64,
            }),
          ),
      };
    }

    if (alg === "PS256" || alg === "rsa-pss-sha256") {
      return {
        algorithm: "rsa-pss-sha256",
        sign: (data) =>
          new Uint8Array(
            cryptoSign("sha256", data, {
              key: keyObj,
              padding: constants.RSA_PKCS1_PSS_PADDING,
              saltLength: 32,
            }),
          ),
      };
    }

    if (alg === "RS256" || alg === "rsa-v1_5-sha256") {
      return {
        algorithm: "rsa-v1_5-sha256",
        sign: (data) => new Uint8Array(cryptoSign("sha256", data, keyObj)),
      };
    }

    throw new AgentBouncerError(`Unsupported RSA JWK alg: ${alg}`, {
      code: "unsupported_jwk_algorithm",
    });
  }

  throw new AgentBouncerError(`Unsupported JWK key type: ${String(kty)}`, {
    code: "unsupported_jwk",
  });
}

export function loadPublicJwkVerifier(
  jwk: Record<string, unknown>,
  expectedAlg?: string | null,
): {
  algorithm: string;
  verify: (data: Uint8Array, signature: Uint8Array) => boolean;
} {
  const kty = jwk.kty;
  const jwkAlg = typeof jwk.alg === "string" ? jwk.alg : undefined;
  const exp = expectedAlg ?? undefined;

  if (kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
    const validEd = new Set([undefined, "EdDSA", "Ed25519", "ed25519"]);
    if (!validEd.has(jwkAlg) || !validEd.has(exp)) {
      throw new Error(`Incompatible Ed25519 alg: ${String(exp ?? jwkAlg)}`);
    }
    const pubKey = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: jwk.x },
      format: "jwk",
    });
    return {
      algorithm: "ed25519",
      verify: (data, sig) => {
        if (sig.byteLength !== 64) return false;
        try {
          return cryptoVerify(null, data, pubKey, sig);
        } catch {
          return false;
        }
      },
    };
  }

  if (kty === "EC" && typeof jwk.x === "string" && typeof jwk.y === "string") {
    const crv = jwk.crv;
    let hashAlg: "sha256" | "sha384" | "sha512";
    let coordSize: number;
    let normAlg: string;

    if (crv === "P-256") {
      const valid = new Set([undefined, "ES256", "ecdsa-p256-sha256"]);
      if (!valid.has(jwkAlg) || !valid.has(exp)) {
        throw new Error("Incompatible P-256 alg");
      }
      hashAlg = "sha256";
      coordSize = 32;
      normAlg = "ecdsa-p256-sha256";
    } else if (crv === "P-384") {
      const valid = new Set([undefined, "ES384", "ecdsa-p384-sha384"]);
      if (!valid.has(jwkAlg) || !valid.has(exp)) {
        throw new Error("Incompatible P-384 alg");
      }
      hashAlg = "sha384";
      coordSize = 48;
      normAlg = "ecdsa-p384-sha384";
    } else if (crv === "P-521") {
      const valid = new Set([undefined, "ES512", "ecdsa-p521-sha512"]);
      if (!valid.has(jwkAlg) || !valid.has(exp)) {
        throw new Error("Incompatible P-521 alg");
      }
      hashAlg = "sha512";
      coordSize = 66;
      normAlg = "ecdsa-p521-sha512";
    } else {
      throw new Error(`Unsupported EC curve: ${String(crv)}`);
    }

    const pubKey = createPublicKey({
      key: { kty: "EC", crv: String(crv), x: jwk.x, y: jwk.y },
      format: "jwk",
    });

    return {
      algorithm: normAlg,
      verify: (data, sig) => {
        if (sig.byteLength !== coordSize * 2) return false;
        try {
          return cryptoVerify(hashAlg, data, { key: pubKey, dsaEncoding: "ieee-p1363" }, sig);
        } catch {
          return false;
        }
      },
    };
  }

  if (kty === "RSA" && typeof jwk.n === "string" && typeof jwk.e === "string") {
    const rsaMap: Record<
      string,
      { norm: string; hash: "sha256" | "sha384" | "sha512"; pssSalt?: number }
    > = {
      RS256: { norm: "rsa-v1_5-sha256", hash: "sha256" },
      "rsa-v1_5-sha256": { norm: "rsa-v1_5-sha256", hash: "sha256" },
      RS384: { norm: "rsa-v1_5-sha384", hash: "sha384" },
      "rsa-v1_5-sha384": { norm: "rsa-v1_5-sha384", hash: "sha384" },
      RS512: { norm: "rsa-v1_5-sha512", hash: "sha512" },
      "rsa-v1_5-sha512": { norm: "rsa-v1_5-sha512", hash: "sha512" },
      PS256: { norm: "rsa-pss-sha256", hash: "sha256", pssSalt: 32 },
      "rsa-pss-sha256": { norm: "rsa-pss-sha256", hash: "sha256", pssSalt: 32 },
      PS384: { norm: "rsa-pss-sha384", hash: "sha384", pssSalt: 48 },
      "rsa-pss-sha384": { norm: "rsa-pss-sha384", hash: "sha384", pssSalt: 48 },
      PS512: { norm: "rsa-pss-sha512", hash: "sha512", pssSalt: 64 },
      "rsa-pss-sha512": { norm: "rsa-pss-sha512", hash: "sha512", pssSalt: 64 },
    };

    if (jwkAlg !== undefined && !rsaMap[jwkAlg]) {
      throw new Error(`Unsupported RSA JWK alg: ${jwkAlg}`);
    }
    if (exp !== undefined && !rsaMap[exp]) {
      throw new Error(`Unsupported RSA expected alg: ${exp}`);
    }
    if (jwkAlg !== undefined && exp !== undefined && rsaMap[jwkAlg]!.norm !== rsaMap[exp]!.norm) {
      throw new Error(`RSA alg mismatch between JWK (${jwkAlg}) and signature (${exp})`);
    }

    const chosen = rsaMap[exp ?? jwkAlg ?? "PS512"]!;
    const pubKey = createPublicKey({
      key: { kty: "RSA", n: jwk.n, e: jwk.e },
      format: "jwk",
    });

    return {
      algorithm: chosen.norm,
      verify: (data, sig) => {
        try {
          if (chosen.pssSalt !== undefined) {
            return cryptoVerify(
              chosen.hash,
              data,
              {
                key: pubKey,
                padding: constants.RSA_PKCS1_PSS_PADDING,
                saltLength: chosen.pssSalt,
              },
              sig,
            );
          }
          return cryptoVerify(chosen.hash, data, pubKey, sig);
        } catch {
          return false;
        }
      },
    };
  }

  throw new Error(`Unsupported JWK kty: ${String(kty)}`);
}

export function canonicalizeJcs(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new AgentBouncerError("Cannot JCS-canonicalize non-finite number (NaN/Infinity).", {
        code: "jcs_non_finite_number",
      });
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJcs(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((key) => rec[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalizeJcs(rec[key])}`).join(",")}}`;
  }
  throw new AgentBouncerError(`Unsupported type in JCS canonicalization: ${typeof value}`, {
    code: "jcs_unsupported_type",
  });
}