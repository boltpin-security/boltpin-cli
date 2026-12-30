// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import { performance } from "node:perf_hooks";
import type { GuardVerdict } from "./guardrails.js";

export interface RuntimeClientConfig {
  runtimeUrl: string;
  adminToken?: string;
  timeoutMs?: number;
  traceparent?: string;
  tracestate?: string;
}

/**
 * Delegate a `tools/call` evaluation to a running Rust `extmcp-runtime`
 * instance (`POST /v1/local/policies/dry-run`). Fails closed on any network
 * error or non-OK response when configured.
 */
export async function evaluateWithRuntime(
  toolName: string,
  args: Record<string, unknown> | undefined,
  config: RuntimeClientConfig
): Promise<GuardVerdict> {
  const start = performance.now();
  const baseUrl = config.runtimeUrl.replace(/\/$/, "");
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (config.adminToken) {
    headers.Authorization = `Bearer ${config.adminToken}`;
  }
  if (config.traceparent) {
    headers.traceparent = config.traceparent;
  }
  if (config.tracestate) {
    headers.tracestate = config.tracestate;
  }

  let res: Response;
  try {
    res = await fetch(`${baseUrl}/v1/local/policies/dry-run`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        tool: toolName,
        arguments: args ?? {},
      }),
      signal: AbortSignal.timeout(config.timeoutMs ?? 2500),
    });
  } catch (err) {
    return {
      decision: "DENY",
      ruleId: "fail_closed_runtime_unreachable",
      reason: `Fail-closed: extmcp-runtime at ${baseUrl} is unreachable (${err instanceof Error ? err.message : String(err)}).`,
      latencyMs: Number((performance.now() - start).toFixed(2)),
      source: "extmcp-runtime",
    };
  }

  if (!res.ok) {
    return {
      decision: "DENY",
      ruleId: "fail_closed_runtime_error",
      reason: `Fail-closed: extmcp-runtime returned HTTP ${res.status}.`,
      latencyMs: Number((performance.now() - start).toFixed(2)),
      source: "extmcp-runtime",
    };
  }

  let data: {
    decision?: string;
    ruleMatched?: string;
    reason?: string;
    latencyMs?: number;
  };
  try {
    data = (await res.json()) as typeof data;
  } catch (err) {
    return {
      decision: "DENY",
      ruleId: "fail_closed_runtime_invalid_response",
      reason: `Fail-closed: extmcp-runtime returned an unparseable JSON response (${err instanceof Error ? err.message : String(err)}).`,
      latencyMs: Number((performance.now() - start).toFixed(2)),
      source: "extmcp-runtime",
    };
  }

  const decision = data.decision === "ALLOW" ? "ALLOW" : "DENY";
  return {
    decision,
    ruleId: data.ruleMatched || (decision === "ALLOW" ? "runtime_permit" : "runtime_deny"),
    reason: data.reason || (decision === "ALLOW" ? "Permitted by extmcp-runtime." : "Denied by extmcp-runtime."),
    latencyMs: typeof data.latencyMs === "number" ? data.latencyMs : Number((performance.now() - start).toFixed(2)),
    source: "extmcp-runtime",
  };
}
