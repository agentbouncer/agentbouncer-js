//tests/contracts-and-policy.test.ts
import { describe, expect, it } from "vitest";
import { BundleSchema, PolicySchema, canonicalSignatureAgent } from "../src/contracts.js";
import { evaluatePolicy } from "../src/policy.js";
import { buildTestBundle, createEd25519KeyPair } from "./helpers/fixtures.js";

describe("contracts & schema validation", () => {
  it("normalizes quoted and trailing-slash Signature-Agent values", () => {
    expect(canonicalSignatureAgent(' "https://bot.example.com///" ')).toBe("https://bot.example.com");
    expect(canonicalSignatureAgent("https://bot.example.com/")).toBe("https://bot.example.com");
  });

  it("rejects duplicate rule IDs and inconsistent credential constraints in PolicySchema", () => {
    expect(() =>
      PolicySchema.parse({
        version: 2,
        defaultEffect: "DENY",
        rules: [
          { id: "r1", name: "R1", effect: "DENY", actions: ["*"], tools: ["*"] },
          { id: "r1", name: "R2", effect: "ALLOW", actions: ["*"], tools: ["*"], credential: "public" },
        ],
      }),
    ).toThrow(/Duplicate rule id/);

    expect(() =>
      PolicySchema.parse({
        version: 2,
        defaultEffect: "DENY",
        rules: [
          {
            id: "r1",
            name: "Invalid tiers on public",
            effect: "ALLOW",
            actions: ["*"],
            tools: ["*"],
            credential: "public",
            providerTiers: ["TIER_1"],
          },
        ],
      }),
    ).toThrow(/providerTiers require signature/);

    expect(() =>
      PolicySchema.parse({
        version: 2,
        defaultEffect: "DENY",
        rules: [
          {
            id: "r2",
            name: "Invalid oauthScopes on signature",
            effect: "ALLOW",
            actions: ["*"],
            tools: ["*"],
            credential: "signature",
            oauthScopes: ["orders:write"],
          },
        ],
      }),
    ).toThrow(/oauthScopes require OAuth/);
  });

  it("rejects invalid bundle lifetimes, project mismatches, and ambiguous key locators", () => {
    const key = createEd25519KeyPair("shared-kid");
    const valid = buildTestBundle();

    expect(() =>
      BundleSchema.parse({
        ...valid,
        refreshAfter: valid.generatedAt,
      }),
    ).toThrow(/Invalid bundle lifetime/);

    expect(() =>
      BundleSchema.parse({
        ...valid,
        project: { ...valid.project, id: "proj_other" },
      }),
    ).toThrow(/Project ids do not match/);

    expect(() =>
      BundleSchema.parse({
        ...valid,
        projectKeys: [
          {
            id: "pk_1",
            name: "PK1",
            kid: "shared-kid",
            signatureAgent: "https://agent.example.com/",
            publicJwk: key.publicJwk,
            scopes: [],
            expiresAt: null,
          },
        ],
        providers: [
          {
            id: "prov_1",
            slug: "prov",
            name: "Provider",
            kind: "AGENT",
            tier: "TIER_1",
            status: "VERIFIED",
            isTrusted: true,
            trustScore: 90,
            abuseScore: 0,
            identityConfidence: 90,
            securityPosture: 90,
            signatureAgent: '"https://agent.example.com"',
            keys: [
              {
                kid: "shared-kid",
                jwk: key.publicJwk,
                alg: "EdDSA",
                notBefore: null,
                expiresAt: null,
              },
            ],
            passports: [],
          },
        ],
      }),
    ).toThrow(/Ambiguous signature key locator/);
  });
});

describe("evaluatePolicy engine", () => {
  const unauthOauth = { status: "none", authenticated: false, scopes: [] };

  it("enforces explicit DENY precedence over ALLOW rules", () => {
    const policy = PolicySchema.parse({
      version: 2,
      defaultEffect: "DENY",
      rules: [
        { id: "allow-all", name: "Allow all", effect: "ALLOW", actions: ["*"], tools: ["*"], credential: "public" },
        { id: "deny-drop", name: "Deny drop", effect: "DENY", actions: ["tools/call"], tools: ["drop_db"] },
      ],
    });

    const decision = evaluatePolicy({
      policy,
      action: "tools/call",
      tool: "drop_db",
      snapshotFresh: true,
      signature: { status: "absent" },
      oauth: unauthOauth,
    });

    expect(decision).toEqual({
      outcome: "deny",
      reason: "explicit_policy_deny",
      matchedRuleId: "deny-drop",
      requiredScopes: [],
      requirements: [],
    });
  });

  it("blocks suspended or banned providers even when signature is cryptographically valid", () => {
    const policy = PolicySchema.parse({
      version: 2,
      defaultEffect: "DENY",
      rules: [
        { id: "allow-public", name: "Public", effect: "ALLOW", actions: ["*"], tools: ["*"], credential: "public" },
      ],
    });

    const decision = evaluatePolicy({
      policy,
      action: "GET",
      tool: null,
      snapshotFresh: true,
      signature: {
        status: "valid",
        provider: { id: "p1", tier: "TIER_1", status: "SUSPENDED", trustScore: 80, abuseScore: 10 },
      },
      oauth: unauthOauth,
    });

    expect(decision.outcome).toBe("deny");
    expect(decision.reason).toBe("provider_blocked");
  });

  it("allows unverified fallback onto public/OAuth rules when signature fails only due to unknown_keyid", () => {
    const policy = PolicySchema.parse({
      version: 2,
      defaultEffect: "DENY",
      rules: [
        { id: "public-docs", name: "Public docs", effect: "ALLOW", actions: ["*"], tools: ["docs"], credential: "public" },
      ],
    });

    const unknownKeyDecision = evaluatePolicy({
      policy,
      action: "tools/call",
      tool: "docs",
      snapshotFresh: true,
      signature: { status: "invalid", reason: "unknown_keyid" },
      oauth: unauthOauth,
    });
    expect(unknownKeyDecision.outcome).toBe("allow");

    const spoofedDecision = evaluatePolicy({
      policy,
      action: "tools/call",
      tool: "docs",
      snapshotFresh: true,
      signature: { status: "invalid", reason: "bad_signature" },
      oauth: unauthOauth,
    });
    expect(spoofedDecision.outcome).toBe("deny");
    expect(spoofedDecision.reason).toBe("bad_signature");
  });

  it("prefers specific tool step_up challenges over wildcard tool challenges", () => {
    const policy = PolicySchema.parse({
      version: 2,
      defaultEffect: "DENY",
      rules: [
        {
          id: "wildcard-sig",
          name: "Wildcard signature",
          effect: "ALLOW",
          actions: ["tools/call"],
          tools: ["*"],
          credential: "signature",
        },
        {
          id: "billing-oauth",
          name: "Billing OAuth",
          effect: "ALLOW",
          actions: ["tools/call"],
          tools: ["charge_card"],
          credential: "oauth",
          oauthScopes: ["billing:charge"],
        },
      ],
    });

    const decision = evaluatePolicy({
      policy,
      action: "tools/call",
      tool: "charge_card",
      snapshotFresh: true,
      signature: { status: "absent" },
      oauth: unauthOauth,
    });

    expect(decision.outcome).toBe("step_up");
    expect(decision.matchedRuleId).toBe("billing-oauth");
    expect(decision.reason).toBe("oauth_token_required");
    expect(decision.requiredScopes).toEqual(["billing:charge"]);
  });

  it("enforces snapshot freshness, required passports, reputation scores, and projectKeyScopes", () => {
    const policy = PolicySchema.parse({
      version: 2,
      defaultEffect: "DENY",
      rules: [
        {
          id: "high-sec",
          name: "High security rule",
          effect: "ALLOW",
          actions: ["*"],
          tools: ["transfer"],
          credential: "signature",
          requireFreshSnapshot: true,
          requiredPassports: ["world_agentkit"],
          minTrustScore: 80,
          maxAbuseScore: 20,
        },
      ],
    });

    const goodProvider = {
      status: "valid" as const,
      provider: { id: "p1", tier: "TIER_1", status: "VERIFIED", trustScore: 90, abuseScore: 5 },
    };

    expect(
      evaluatePolicy({
        policy,
        action: "POST",
        tool: "transfer",
        snapshotFresh: false,
        signature: goodProvider,
        oauth: unauthOauth,
        verifiedPassportSchemes: ["world_agentkit"],
      }).reason,
    ).toBe("fresh_snapshot_required");

    expect(
      evaluatePolicy({
        policy,
        action: "POST",
        tool: "transfer",
        snapshotFresh: true,
        signature: goodProvider,
        oauth: unauthOauth,
        verifiedPassportSchemes: [],
      }).reason,
    ).toBe("passport_required");

    expect(
      evaluatePolicy({
        policy,
        action: "POST",
        tool: "transfer",
        snapshotFresh: true,
        signature: {
          status: "valid",
          provider: { id: "p1", tier: "TIER_1", status: "VERIFIED", trustScore: 60, abuseScore: 5 },
        },
        oauth: unauthOauth,
        verifiedPassportSchemes: ["world_agentkit"],
      }).reason,
    ).toBe("reputation_threshold_not_met");

    expect(
      evaluatePolicy({
        policy,
        action: "POST",
        tool: "transfer",
        snapshotFresh: true,
        signature: goodProvider,
        oauth: unauthOauth,
        verifiedPassportSchemes: ["world_agentkit"],
      }).outcome,
    ).toBe("allow");
  });
});