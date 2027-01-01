// SDK/src/contracts.ts
import { z } from "zod";

const Id = z.string().min(1).max(300);
const Timestamp = z.string().datetime({ offset: true });
const Counter = z.string().regex(/^(0|[1-9][0-9]*)$/).max(40);
const StringList = z.array(z.string().min(1).max(200)).max(100);
const Base64Url = z.string().min(1).max(4096).regex(/^[A-Za-z0-9_-]+$/);

export const AlgorithmSchema = z.enum([
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
]);

export const SybilResistanceSchema = z.enum(["NONE", "LOW", "MEDIUM", "HIGH"]);
export type SybilResistanceLevel = z.infer<typeof SybilResistanceSchema>;

const JwkCommon = {
  kid: z.string().min(1).max(300).optional(),
  alg: AlgorithmSchema.optional(),
  use: z.literal("sig").optional(),
  key_ops: z.tuple([z.literal("verify")]).optional(),
  ext: z.boolean().optional(),
};

export const PublicJwkSchema = z.discriminatedUnion("kty", [
  z.strictObject({
    ...JwkCommon,
    kty: z.literal("RSA"),
    n: Base64Url,
    e: Base64Url,
  }),
  z.strictObject({
    ...JwkCommon,
    kty: z.literal("EC"),
    crv: z.enum(["P-256", "P-384", "P-521"]),
    x: Base64Url,
    y: Base64Url,
  }),
  z.strictObject({
    ...JwkCommon,
    kty: z.literal("OKP"),
    crv: z.literal("Ed25519"),
    x: Base64Url.length(43),
  }),
]);

export const PublicJwksSchema = z.strictObject({
  keys: z.array(PublicJwkSchema).min(1).max(100),
});

export const ProviderTierSchema = z.enum([
  "TIER_1",
  "TIER_2",
  "TIER_3",
  "INTERNAL_TEST",
  "UNKNOWN",
]);

const RuleBase = {
  id: Id,
  name: z.string().min(1).max(120),
  actions: StringList.min(1),
  tools: StringList.min(1),
};

const DenyRuleSchema = z.strictObject({
  ...RuleBase,
  effect: z.literal("DENY"),
});

const AllowRuleSchema = z.strictObject({
  ...RuleBase,
  effect: z.literal("ALLOW"),
  credential: z.enum(["public", "signature", "oauth", "signature_and_oauth"]),
  signerTypes: z.array(z.enum(["PROVIDER", "PROJECT_KEY"])).min(1).max(2).default(["PROVIDER", "PROJECT_KEY"]),
  providerTiers: z.array(ProviderTierSchema).max(5).default([]),
  minTrustScore: z.number().int().min(0).max(100).default(0),
  maxAbuseScore: z.number().int().min(0).max(100).default(100),
  oauthScopes: StringList.default([]),
  projectKeyScopes: StringList.default([]),
  requiredPassports: StringList.default([]),
  requireFreshSnapshot: z.boolean().default(false),
  minPrincipalSybilResistance: SybilResistanceSchema.default("NONE"),
  requireIntentMandate: z.boolean().default(false),
});

export const AgentPolicyModeSchema = z.enum([
  "MONITOR_ONLY",
  "BLOCK_UNKNOWN",
  "ALLOW_TIER_1_ONLY",
  "ALLOW_TIER_1_AND_2",
  "CUSTOM",
]);

export type AgentPolicyMode = z.infer<typeof AgentPolicyModeSchema>;

export const PolicySchema = z
  .strictObject({
    version: z.literal(2),
    defaultEffect: z.literal("DENY"),
    rules: z.array(z.discriminatedUnion("effect", [DenyRuleSchema, AllowRuleSchema])).max(100),
  })
  .superRefine((policy, ctx) => {
    const ids = new Set<string>();

    for (const rule of policy.rules) {
      if (ids.has(rule.id)) {
        ctx.addIssue({ code: "custom", message: `Duplicate rule id: ${rule.id}` });
      }
      ids.add(rule.id);

      if (rule.effect !== "ALLOW") {
        continue;
      }

      const needsSignature = rule.credential === "signature" || rule.credential === "signature_and_oauth";
      const needsOAuth = rule.credential === "oauth" || rule.credential === "signature_and_oauth";

      if (rule.providerTiers.length > 0 && !needsSignature) {
        ctx.addIssue({ code: "custom", message: "providerTiers require signature" });
      }
      if (rule.projectKeyScopes.length > 0 && !needsSignature) {
        ctx.addIssue({ code: "custom", message: "projectKeyScopes require signature" });
      }
      if (rule.oauthScopes.length > 0 && !needsOAuth) {
        ctx.addIssue({ code: "custom", message: "oauthScopes require OAuth" });
      }
      if ((rule.minTrustScore > 0 || rule.maxAbuseScore < 100) && !needsSignature) {
        ctx.addIssue({ code: "custom", message: "reputation bounds require signature" });
      }
    }
  });

export type Policy = z.infer<typeof PolicySchema>;
export type PolicyInput = z.input<typeof PolicySchema>;

export const PassportIssuerSchema = z.strictObject({
  issuer: Id,
  schemes: StringList.min(1),
  algorithms: z.array(AlgorithmSchema).min(1).max(10),
  jwks: PublicJwksSchema,
  keysValidUntil: Timestamp,
});

export type PassportIssuer = z.infer<typeof PassportIssuerSchema>;

export const OAuthIssuerSchema = z.strictObject({
  issuer: Id,
  audience: Id,
  algorithms: z.array(AlgorithmSchema).min(1).max(10),
  tokenType: z.string().min(1).max(80),
  requiredScopes: StringList,
  jwks: PublicJwksSchema,
  keysValidUntil: Timestamp,
});

const ProviderKeySchema = z.strictObject({
  kid: Id,
  jwk: PublicJwkSchema,
  alg: z.string().min(1).max(32),
  notBefore: Timestamp.nullable(),
  expiresAt: Timestamp.nullable(),
});

export const ProviderPassportStatusSchema = z.enum(["ACTIVE", "EXPIRED", "REVOKED", "SUSPENDED"]);

export const ProviderPassportSchema = z.strictObject({
  scheme: z.string().min(1).max(80),
  assertionType: z.string().min(1).max(80),
  issuer: z.string().min(1).max(300),
  status: ProviderPassportStatusSchema.default("ACTIVE"),
  scope: z.string().max(300).optional(),
  subject: z.string().min(1).max(500).nullable().default(null),
  subjectHash: z.string().min(1).max(128).optional(),
  humanId: z.string().min(1).max(300).nullable().optional(),
  score: z.number().int().min(0).max(100).nullable().default(null),
  verifiedAt: Timestamp.nullable().optional(),
  expiresAt: Timestamp.nullable().default(null),
  claims: z.record(z.string(), z.unknown()).optional(),
});

export type ProviderPassport = z.infer<typeof ProviderPassportSchema>;

export const ProviderSchema = z.strictObject({
  id: Id,
  slug: z.string().min(1).max(120),
  name: z.string().min(1).max(300),
  kind: z.string().min(1).max(80),
  tier: ProviderTierSchema,
  status: z.string().min(1).max(80),
  isTrusted: z.boolean(),
  isMultiTenant: z.boolean().default(false),
  sybilResistance: SybilResistanceSchema.default("LOW"),
  domainAgeDays: z.number().int().min(0).nullable().default(null),
  trustScore: z.number().int(),
  abuseScore: z.number().int(),
  identityConfidence: z.number().int(),
  securityPosture: z.number().int(),
  signatureAgent: z.string().min(1).max(700),
  keys: z.array(ProviderKeySchema).max(500),
  passports: z.array(ProviderPassportSchema).max(50).default([]),
});

const ProjectKeySchema = z.strictObject({
  id: Id,
  name: z.string().min(1).max(120),
  kid: Id,
  signatureAgent: z.string().min(1).max(700),
  publicJwk: PublicJwkSchema,
  scopes: StringList,
  expiresAt: Timestamp.nullable(),
});

export function canonicalSignatureAgent(value: string) {
  let result = value.trim();

  if (result.startsWith('"') && result.endsWith('"')) {
    const decoded: unknown = JSON.parse(result);
    if (typeof decoded !== "string") {
      throw new Error("invalid_signature_agent");
    }
    result = decoded;
  }

  return result.replace(/\/+$/, "");
}

export const DdosConfigSchema = z.strictObject({
  enabled: z.boolean().default(true),
  windowSeconds: z.number().int().min(5).max(3600).default(60),
  maxRequestsPerIp: z.number().int().min(1).max(100_000).default(60),
  verifiedMaxRequestsPerIp: z.number().int().min(1).max(500_000).default(300),
  autoBlockMinutes: z.number().int().min(0).max(43_200).default(15),
  blockedIps: z.array(z.string().min(1).max(128)).max(5000).default([]),
});

export type BundleDdosConfig = z.infer<typeof DdosConfigSchema>;

export const ThreatSanctionPrincipalSchema = z.strictObject({
  anchorId: z.string().min(1).max(160),
  action: z.enum(["BLOCK", "QUARANTINE"]),
  abuseScore: z.number().int().min(0).max(100).default(100),
  expiresAt: Timestamp.nullable().default(null),
});

export const ThreatDeltaPayloadSchema = z.strictObject({
  sequence: Counter.default("0"),
  generatedAt: Timestamp.optional(),
  revokedKeyLocators: z.array(z.string().min(1).max(900)).max(200_000).default([]),
  sanctionedPrincipals: z.array(ThreatSanctionPrincipalSchema).max(200_000).default([]),
  revokedMandateIds: z.array(z.string().min(1).max(200)).max(200_000).default([]),
});

export type ThreatDeltaPayload = z.infer<typeof ThreatDeltaPayloadSchema>;

export const BundleSchema = z
  .strictObject({
    schemaVersion: z.literal(2),
    issuer: Id,
    bundleId: Id,
    projectId: Id,
    bundleSequence: Counter,
    registryRevision: Counter,
    generatedAt: Timestamp,
    refreshAfter: Timestamp,
    offlineUntil: Timestamp,
    project: z.strictObject({
      id: Id,
      policyMode: AgentPolicyModeSchema.default("CUSTOM"),
      policyConfig: PolicySchema,
      ddos: DdosConfigSchema.optional(),
    }),
    oauthIssuers: z.array(OAuthIssuerSchema).max(100),
    passportIssuers: z.array(PassportIssuerSchema).max(100).default([]),
    projectKeys: z.array(ProjectKeySchema).max(1000),
    providers: z.array(ProviderSchema).max(100_000),
    threatDelta: ThreatDeltaPayloadSchema.optional(),
  })
  .superRefine((bundle, ctx) => {
    if (
      !(
        Date.parse(bundle.generatedAt) < Date.parse(bundle.refreshAfter) &&
        Date.parse(bundle.refreshAfter) < Date.parse(bundle.offlineUntil)
      )
    ) {
      ctx.addIssue({ code: "custom", message: "Invalid bundle lifetime" });
    }

    if (bundle.project.id !== bundle.projectId) {
      ctx.addIssue({ code: "custom", message: "Project ids do not match" });
    }

    const issuers = new Set<string>();
    for (const issuer of bundle.oauthIssuers) {
      if (issuers.has(issuer.issuer)) {
        ctx.addIssue({ code: "custom", message: "Duplicate OAuth issuer" });
      }
      issuers.add(issuer.issuer);
    }

    const locators = new Set<string>();
    const addLocator = (signatureAgent: string, kid: string) => {
      let locator: string;
      try {
        locator = canonicalSignatureAgent(signatureAgent) + "\0" + kid;
      } catch {
        ctx.addIssue({ code: "custom", message: "Invalid Signature-Agent" });
        return;
      }

      if (locators.has(locator)) {
        ctx.addIssue({ code: "custom", message: "Ambiguous signature key locator" });
      }
      locators.add(locator);
    };

    for (const key of bundle.projectKeys) {
      addLocator(key.signatureAgent, key.kid);
    }

    for (const provider of bundle.providers) {
      for (const key of provider.keys) {
        addLocator(provider.signatureAgent, key.kid);
      }
    }
  });

export type PolicyBundle = z.infer<typeof BundleSchema>;