// SDK/src/mcp.ts
import { createHash } from "node:crypto";
import type { AgentBouncer } from "./client.js";
import { getRequiredOAuthScopes, isOAuthRequired, isOAuthScopeDenied } from "./oauth.js";
import { readLimitedJson } from "./read-limited-json.js";
import { computeJcsArgumentsSha256 } from "./receipts.js";
import type {
  AgentBouncerVerificationResult,
  PasskeyStepUpMcpConfig,
  VerifyRequestOptions,
} from "./types.js";

export type ExtractedMcpOperation = {
  jsonRpcId: string | number | null;
  method: string;
  action: string;
  tool: string | null;
  cleanArguments?: Record<string, unknown> | null;
  jcsArgumentsSha256?: string | null;
  embeddedMandateJwt?: string | null;
};

export type VerifyMcpRequestOptions = Omit<VerifyRequestOptions, "action" | "tool"> & {
  resourceMetadataUrl?: string;
  maxBodyBytes?: number;
  allowBatch?: boolean;
  poweredByHeader?: boolean;
  enablePasskeyStepUp?: boolean;
  passkeyStepUp?: PasskeyStepUpMcpConfig;
};

export type McpGuardResult =
  | {
      allowed: true;
      operations: ExtractedMcpOperation[];
      verification: AgentBouncerVerificationResult;
      response: null;
    }
  | {
      allowed: false;
      operations: ExtractedMcpOperation[];
      verification: AgentBouncerVerificationResult;
      response: Response;
    };

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function escapeHeaderParam(value: string): string {
  return value.replace(/[\r\n"\\]/g, "");
}

function extractSingleRpcOperation(entry: unknown): ExtractedMcpOperation | null {
  if (!isRecord(entry) || entry.jsonrpc !== "2.0" || typeof entry.method !== "string" || !entry.method.trim()) {
    return null;
  }

  const method = entry.method.trim().slice(0, 120);
  const rawId = entry.id;
  const jsonRpcId = typeof rawId === "string" || typeof rawId === "number" ? rawId : null;
  const params = isRecord(entry.params) ? entry.params : null;

  let tool: string | null = null;
  let cleanArguments: Record<string, unknown> | null = null;
  let jcsArgumentsSha256: string | null = null;
  let embeddedMandateJwt: string | null = null;

  if (method === "tools/call" && typeof params?.name === "string" && params.name.trim()) {
    tool = params.name.trim().slice(0, 120);
    const rawArgs = isRecord(params.arguments) ? params.arguments : {};
    const copy: Record<string, unknown> = { ...rawArgs };
    if (typeof copy._agentbouncer_mandate === "string" && copy._agentbouncer_mandate.trim()) {
      embeddedMandateJwt = copy._agentbouncer_mandate.trim();
      delete copy._agentbouncer_mandate;
    }
    cleanArguments = copy;
    jcsArgumentsSha256 = computeJcsArgumentsSha256(copy);
  } else if (method === "prompts/get" && typeof params?.name === "string" && params.name.trim()) {
    tool = `prompt:${params.name.trim().slice(0, 110)}`;
  } else if (method === "resources/read" && typeof params?.uri === "string" && params.uri.trim()) {
    tool = `resource:${params.uri.trim().slice(0, 110)}`;
  }

  return {
    jsonRpcId,
    method,
    action: method,
    tool,
    cleanArguments,
    jcsArgumentsSha256,
    embeddedMandateJwt,
  };
}

function buildStepUpChallengeMcpResponse(params: {
  jsonRpcId: string | number | null;
  tool: string;
  stepUpCode: string;
  approvalUrl: string;
  expiresAt: string;
  delivery: "mcp_tool_result" | "jsonrpc_error";
  decisionId?: string | null;
  poweredByHeader?: boolean;
}): Response {
  const {
    jsonRpcId,
    tool,
    stepUpCode,
    approvalUrl,
    expiresAt,
    delivery,
    decisionId,
    poweredByHeader = true,
  } = params;

  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    "x-agentbouncer-approval-url": escapeHeaderParam(approvalUrl),
    "x-agentbouncer-step-up-code": escapeHeaderParam(stepUpCode),
    ...(poweredByHeader ? { "x-protected-by": "AgentBouncer" } : {}),
    ...(poweredByHeader && decisionId ? { "x-agentbouncer-decision-id": decisionId } : {}),
  });

  const promptText = [
    `ACTION PAUSED — HUMAN BIOMETRIC PASSKEY APPROVAL REQUIRED.`,
    `Ask the user to review and approve '${tool}' via FaceID / TouchID at this one-time link:`,
    approvalUrl,
    `Once the user confirms they have approved, retry this exact tool call with identical arguments.`,
  ].join("\n");

  if (delivery === "jsonrpc_error") {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: jsonRpcId,
        error: {
          code: -32042,
          message: promptText,
          data: {
            reason: "passkey_step_up_required",
            stepUpCode,
            approvalUrl,
            expiresAt,
            decisionId: decisionId ?? null,
          },
        },
      }),
      { status: 403, headers },
    );
  }

  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: jsonRpcId,
      result: {
        isError: true,
        structuredContent: {
          status: "step_up_approval_required",
          reason: "passkey_step_up_required",
          tool,
          stepUpCode,
          approvalUrl,
          expiresAt,
        },
        content: [
          {
            type: "text",
            text: promptText,
          },
        ],
      },
    }),
    { status: 200, headers },
  );
}

function cloneRequestWithMandateHeader(original: Request, mandateJwt: string): Request {
  const headers = new Headers(original.headers);
  headers.set("agent-intent-mandate", mandateJwt);
  return new Request(original.url, {
    method: original.method,
    headers,
  });
}

export function buildMcpWwwAuthenticateHeader(params: {
  verification: AgentBouncerVerificationResult;
  requestUrl: string;
  resourceMetadataUrl?: string;
}): string | null {
  const { verification, requestUrl, resourceMetadataUrl } = params;
  const oauthNeeded = isOAuthRequired(verification);
  const scopeDenied = isOAuthScopeDenied(verification);

  if (!oauthNeeded && !scopeDenied) {
    return null;
  }

  const origin = new URL(requestUrl).origin;
  const metadataUrl = resourceMetadataUrl ?? `${origin}/.well-known/oauth-protected-resource`;
  const scopes = getRequiredOAuthScopes(verification);

  const parts = [`resource_metadata="${escapeHeaderParam(metadataUrl)}"`];

  if (scopes.length > 0) {
    parts.push(`scope="${escapeHeaderParam(scopes.join(" "))}"`);
  }

  if (scopeDenied) {
    parts.push(`error="insufficient_scope"`);
  } else if (verification.oauth && verification.oauth.status !== "none" && !verification.oauth.authenticated) {
    parts.push(`error="invalid_token"`);
  }

  return `Bearer ${parts.join(", ")}`;
}

export function createMcpDenialResponse(params: {
  verification: AgentBouncerVerificationResult;
  requestUrl: string;
  resourceMetadataUrl?: string;
  jsonRpcId?: string | number | null;
  poweredByHeader?: boolean;
}): Response {
  const { verification, requestUrl, resourceMetadataUrl, jsonRpcId = null, poweredByHeader = true } = params;
  if (verification.reason === "policy_snapshot_unavailable") {
    return Response.json(
      {
        jsonrpc: "2.0",
        id: jsonRpcId,
        error: {
          code: -32053,
          message: "AgentBouncer policy unavailable",
          data: {
            reason: verification.reason,
            ...(poweredByHeader ? { protectedBy: "https://agentbouncer.io" } : {}),
          },
        },
      },
      {
        status: 503,
        headers: {
          "cache-control": "private, no-store",
          "retry-after": "5",
          ...(poweredByHeader ? { "x-protected-by": "AgentBouncer" } : {}),
        },
      },
    );
  }

  const isRateLimited = verification.reason === "rate_limit_exceeded" || verification.reason === "ip_blocked";
  const oauthNeeded = !isRateLimited && isOAuthRequired(verification);
  const scopeDenied = !isRateLimited && isOAuthScopeDenied(verification);

  const status = isRateLimited ? 429 : scopeDenied ? 403 : oauthNeeded ? 401 : 403;
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    ...(isRateLimited ? { "retry-after": String(verification.retryAfterSeconds ?? 60) } : {}),
    ...(poweredByHeader ? { "x-protected-by": "AgentBouncer" } : {}),
    ...(poweredByHeader && verification.decisionId
      ? { "x-agentbouncer-decision-id": verification.decisionId }
      : {}),
  });

  const wwwAuth = buildMcpWwwAuthenticateHeader({
    verification,
    requestUrl,
    resourceMetadataUrl,
  });

  if (wwwAuth) {
    headers.set("www-authenticate", wwwAuth);
  }
  if (
    status === 403 &&
    !isRateLimited &&
    !scopeDenied &&
    (verification.decision?.requirements.includes("agent_identity") ||
      verification.reason === "agent_identity_required" ||
      verification.reason === "unknown_keyid" ||
      verification.reason === "signature_agent_mismatch" ||
      verification.reason === "passport_required")
  ) {
    headers.set(
      "accept-signature",
      'sig1=("@authority" "signature-agent");tag="web-bot-auth", sig-ucp=("@method" "@path" "@authority" "content-digest");tag="ucp-rest-request"',
    );
  }

  const body = {
    jsonrpc: "2.0",
    id: jsonRpcId,
    error: {
      code: isRateLimited ? -32029 : status === 401 ? -32001 : -32003,
      message: isRateLimited
        ? "Rate limit exceeded"
        : status === 401
          ? "Authentication required"
          : scopeDenied
            ? "Insufficient OAuth scope"
            : "Access denied by AgentBouncer policy",
      data: {
        reason: verification.reason ?? "access_denied",
        decisionId: verification.decisionId ?? null,
        ...(scopesIfAny(verification)),
        ...(poweredByHeader ? { protectedBy: "https://agentbouncer.io" } : {}),
      },
    },
  };

  return new Response(JSON.stringify(body), { status, headers });
}

function scopesIfAny(verification: AgentBouncerVerificationResult) {
  const scopes = getRequiredOAuthScopes(verification);
  return scopes.length > 0 ? { requiredScopes: scopes } : {};
}

export async function verifyMcpRequest(
  bouncer: AgentBouncer,
  options: VerifyMcpRequestOptions,
): Promise<McpGuardResult> {
  const {
    request,
    resourceMetadataUrl,
    maxBodyBytes = 1024 * 1024,
    allowBatch = true,
    enablePasskeyStepUp,
    passkeyStepUp,
    ...rest
  } = options;
  const httpMethod = request.method.toUpperCase();
  const effectiveUrl = options.targetUrl ?? request.url;
  const stepUpActive = enablePasskeyStepUp === true || passkeyStepUp?.enabled === true;
  const stepUpDelivery = passkeyStepUp?.delivery ?? "mcp_tool_result";

  if (httpMethod === "GET" || httpMethod === "DELETE") {
    const syntheticOp: ExtractedMcpOperation = {
      jsonRpcId: null,
      method: httpMethod,
      action: httpMethod === "GET" ? "mcp/sse" : "mcp/session.delete",
      tool: null,
    };

    const verification = await bouncer.verify({
      ...rest,
      request,
      action: syntheticOp.action,
      tool: null,
    });

    if (!verification.allowed) {
      return {
        allowed: false,
        operations: [syntheticOp],
        verification,
        response: createMcpDenialResponse({
          verification,
          requestUrl: effectiveUrl,
          resourceMetadataUrl,
          poweredByHeader: options.poweredByHeader,
        }),
      };
    }

    return {
      allowed: true,
      operations: [syntheticOp],
      verification,
      response: null,
    };
  }

  if (httpMethod !== "POST") {
    const syntheticResult: AgentBouncerVerificationResult = {
      verified: false,
      allowed: false,
      reason: "method_not_allowed",
    };

    return {
      allowed: false,
      operations: [],
      verification: syntheticResult,
      response: new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `HTTP method ${httpMethod} is not supported on MCP endpoint` },
        }),
        {
          status: 405,
          headers: {
            allow: "POST, GET, DELETE",
            "content-type": "application/json; charset=utf-8",
          },
        },
      ),
    };
  }

  let parsedJson: unknown;
  try {
    parsedJson = await readLimitedJson(request.clone(), maxBodyBytes);
  } catch (error) {
    const tooLarge = error instanceof Error && error.message === "body_too_large";
    const syntheticResult: AgentBouncerVerificationResult = {
      verified: false,
      allowed: false,
      reason: tooLarge ? "request_body_too_large" : "invalid_mcp_jsonrpc_body",
    };

    return {
      allowed: false,
      operations: [],
      verification: syntheticResult,
      response: new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            message: tooLarge ? "Request payload too large" : "Parse error: invalid JSON-RPC payload",
          },
        }),
        {
          status: tooLarge ? 413 : 400,
          headers: { "content-type": "application/json; charset=utf-8" },
        },
      ),
    };
  }

  const entries = Array.isArray(parsedJson) ? parsedJson : [parsedJson];

  if (Array.isArray(parsedJson) && (!allowBatch || entries.length === 0 || entries.length > 50)) {
    const syntheticResult: AgentBouncerVerificationResult = {
      verified: false,
      allowed: false,
      reason: !allowBatch ? "mcp_batch_not_allowed" : "invalid_mcp_batch_size",
    };

    return {
      allowed: false,
      operations: [],
      verification: syntheticResult,
      response: new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid JSON-RPC batch request" },
        }),
        { status: 400, headers: { "content-type": "application/json; charset=utf-8" } },
      ),
    };
  }

  const operations: ExtractedMcpOperation[] = [];
  for (const entry of entries) {
    const extracted = extractSingleRpcOperation(entry);
    if (!extracted) {
      if (isRecord(entry) && entry.jsonrpc === "2.0" && ("result" in entry || "error" in entry)) {
        operations.push({
          jsonRpcId: typeof entry.id === "string" || typeof entry.id === "number" ? entry.id : null,
          method: "mcp/client_response",
          action: "mcp/client_response",
          tool: null,
        });
        continue;
      }

      const syntheticResult: AgentBouncerVerificationResult = {
        verified: false,
        allowed: false,
        reason: "invalid_mcp_jsonrpc_message",
      };

      return {
        allowed: false,
        operations: [],
        verification: syntheticResult,
        response: new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid Request: expected JSON-RPC 2.0 message" },
          }),
          { status: 400, headers: { "content-type": "application/json; charset=utf-8" } },
        ),
      };
    }

    operations.push(extracted);
  }

  const firstOp = operations[0]!;
  const extractedCtx =
    firstOp.tool && firstOp.cleanArguments && passkeyStepUp?.extractContext
      ? passkeyStepUp.extractContext({ tool: firstOp.tool, argumentsPayload: firstOp.cleanArguments })
      : null;

  const effectiveAmountMinor = rest.requestedAmountMinor ?? extractedCtx?.amountMinor ?? null;
  const effectiveCurrency = rest.requestedCurrency ?? extractedCtx?.currency ?? null;
  const effectiveCartDigest = rest.requestedCartDigestSha256 ?? extractedCtx?.cartDigestSha256 ?? null;

  const initialVerifyRequest =
    firstOp.embeddedMandateJwt && !request.headers.has("agent-intent-mandate")
      ? new Request(request.url, {
          method: request.method,
          headers: (() => {
            const h = new Headers(request.headers);
            h.set("agent-intent-mandate", firstOp.embeddedMandateJwt);
            return h;
          })(),
          body: await request.clone().arrayBuffer(),
        })
      : request.clone();

  let lastVerification = await bouncer.verify({
    ...rest,
    request: initialVerifyRequest,
    action: firstOp.action,
    tool: firstOp.tool,
    requestedAmountMinor: effectiveAmountMinor,
    requestedCurrency: effectiveCurrency,
    requestedCartDigestSha256: effectiveCartDigest,
    requestedArgumentsSha256: firstOp.jcsArgumentsSha256 ?? rest.requestedArgumentsSha256 ?? null,
  });

  if (
    !lastVerification.allowed &&
    stepUpActive &&
    operations.length === 1 &&
    firstOp.action === "tools/call" &&
    firstOp.tool &&
    firstOp.jcsArgumentsSha256 &&
    (lastVerification.reason === "intent_mandate_required" ||
      lastVerification.reason === "principal_anchor_required")
  ) {
    const callerKey =
      lastVerification.callerProof?.jwkThumbprint ??
      lastVerification.oauth?.sub ??
      lastVerification.provider?.id ??
      rest.clientIp ??
      "anon";
    const operationKey = createHash("sha256")
      .update(`${callerKey}|${firstOp.tool}|${firstOp.jcsArgumentsSha256}`)
      .digest("hex");

    const existingPending = bouncer.getPendingStepUpInternal(operationKey);
    if (existingPending) {
      try {
        const polled = await bouncer.pollStepUpApproval(existingPending.stepUpCode, { consume: false });
        if (polled.status === "APPROVED" && polled.mandateJwt) {
          const upgradedVerification = await bouncer.verifyBatchOperationInternal({
            ...rest,
            request: cloneRequestWithMandateHeader(request, polled.mandateJwt),
            action: firstOp.action,
            tool: firstOp.tool,
            requestedAmountMinor: effectiveAmountMinor,
            requestedCurrency: effectiveCurrency,
            requestedCartDigestSha256: effectiveCartDigest,
            requestedArgumentsSha256: firstOp.jcsArgumentsSha256,
            alreadyVerifiedFirstResult: lastVerification,
          });

          if (upgradedVerification.allowed) {
            bouncer.deletePendingStepUpInternal(operationKey);
            void bouncer.pollStepUpApproval(existingPending.stepUpCode, { consume: true }).catch(() => {});
            return {
              allowed: true,
              operations,
              verification: upgradedVerification,
              response: null,
            };
          }
        } else if (polled.status === "PENDING") {
          return {
            allowed: false,
            operations,
            verification: lastVerification,
            response: buildStepUpChallengeMcpResponse({
              jsonRpcId: firstOp.jsonRpcId,
              tool: firstOp.tool,
              stepUpCode: existingPending.stepUpCode,
              approvalUrl: existingPending.approvalUrl,
              expiresAt: existingPending.expiresAt,
              delivery: stepUpDelivery,
              decisionId: lastVerification.decisionId,
              poweredByHeader: options.poweredByHeader,
            }),
          };
        } else {
          bouncer.deletePendingStepUpInternal(operationKey);
        }
      } catch {}
    }

    try {
      const created = await bouncer.createStepUpApproval({
        tool: firstOp.tool,
        jcsArgumentsSha256: firstOp.jcsArgumentsSha256,
        actionSummary: extractedCtx?.actionSummary ?? null,
        amountMinor: effectiveAmountMinor != null ? String(effectiveAmountMinor) : null,
        currency: effectiveCurrency,
        cartDigestSha256: effectiveCartDigest,
        merchantOrigin: new URL(effectiveUrl).origin,
        verification: lastVerification,
        ttlSeconds: passkeyStepUp?.ttlSeconds,
      });

      bouncer.setPendingStepUpInternal(operationKey, {
        stepUpCode: created.stepUpCode,
        approvalUrl: created.approvalUrl,
        expiresAt: created.expiresAt,
        expiresAtMs: Date.parse(created.expiresAt),
      });

      return {
        allowed: false,
        operations,
        verification: lastVerification,
        response: buildStepUpChallengeMcpResponse({
          jsonRpcId: firstOp.jsonRpcId,
          tool: firstOp.tool,
          stepUpCode: created.stepUpCode,
          approvalUrl: created.approvalUrl,
          expiresAt: created.expiresAt,
          delivery: stepUpDelivery,
          decisionId: lastVerification.decisionId,
          poweredByHeader: options.poweredByHeader,
        }),
      };
    } catch {}
  }

  if (!lastVerification.allowed) {
    return {
      allowed: false,
      operations,
      verification: lastVerification,
      response: createMcpDenialResponse({
        verification: lastVerification,
        requestUrl: effectiveUrl,
        resourceMetadataUrl,
        jsonRpcId: firstOp.jsonRpcId,
        poweredByHeader: options.poweredByHeader,
      }),
    };
  }

  if (operations.length > 1) {
    for (let i = 1; i < operations.length; i += 1) {
      const op = operations[i]!;
      const opCheck = await bouncer.verifyBatchOperationInternal({
        ...rest,
        request,
        action: op.action,
        tool: op.tool,
        requestedArgumentsSha256: op.jcsArgumentsSha256 ?? null,
        alreadyVerifiedFirstResult: lastVerification,
      });

      if (!opCheck.allowed) {
        return {
          allowed: false,
          operations,
          verification: opCheck,
          response: createMcpDenialResponse({
            verification: opCheck,
            requestUrl: effectiveUrl,
            resourceMetadataUrl,
            jsonRpcId: op.jsonRpcId,
            poweredByHeader: options.poweredByHeader,
          }),
        };
      }

      lastVerification = opCheck;
    }
  }

  return {
    allowed: true,
    operations,
    verification: lastVerification,
    response: null,
  };
}

export function applyMcpResponseHeaders(
  response: Response,
  options?: { decisionId?: string | null; poweredByHeader?: boolean },
): Response {
  const showBrand = options?.poweredByHeader !== false;
  const decisionId = options?.decisionId ?? null;

  const needsCacheControl = !response.headers.has("cache-control");
  const needsBrand = showBrand && !response.headers.has("x-protected-by");
  const needsDecision = showBrand && Boolean(decisionId) && !response.headers.has("x-agentbouncer-decision-id");

  if (!needsCacheControl && !needsBrand && !needsDecision) {
    return response;
  }

  try {
    if (needsCacheControl) response.headers.set("cache-control", "private, no-store");
    if (needsBrand) response.headers.set("x-protected-by", "AgentBouncer");
    if (needsDecision && decisionId) response.headers.set("x-agentbouncer-decision-id", decisionId);
    return response;
  } catch {
    const cloned = new Headers(response.headers);
    if (needsCacheControl) cloned.set("cache-control", "private, no-store");
    if (needsBrand) cloned.set("x-protected-by", "AgentBouncer");
    if (needsDecision && decisionId) cloned.set("x-agentbouncer-decision-id", decisionId);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: cloned,
    });
  }
}

export function withMcpProtection(
  bouncer: AgentBouncer,
  handler: (
    request: Request,
    context: { verification: AgentBouncerVerificationResult; operations: ExtractedMcpOperation[] },
  ) => Promise<Response> | Response,
  options?: Omit<VerifyMcpRequestOptions, "request">,
) {
  return async (request: Request): Promise<Response> => {
    const guard = await verifyMcpRequest(bouncer, { ...options, request });
    if (!guard.allowed) {
      return applyMcpResponseHeaders(guard.response, {
        decisionId: guard.verification.decisionId,
        poweredByHeader: options?.poweredByHeader,
      });
    }
    const response = await handler(request, {
      verification: guard.verification,
      operations: guard.operations,
    });
    return applyMcpResponseHeaders(response, {
      decisionId: guard.verification.decisionId,
      poweredByHeader: options?.poweredByHeader,
    });
  };
}