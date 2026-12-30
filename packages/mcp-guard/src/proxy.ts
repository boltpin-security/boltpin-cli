// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import fs from "node:fs";
import path from "node:path";
import type { ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import {
  evaluateDefaultGuardrails,
  extractInvocationTelemetry,
  type GuardMode,
  type GuardVerdict,
} from "./guardrails.js";
import {
  digestToolDefinition,
  type McpToolDefinition,
  type ToolLockEntry,
  type ToolLockfile,
} from "./jcs.js";
import { analyzeToolDefinition } from "./owasp-mcp03.js";
import {
  inspectResponsePayload,
  type ResponseActionMode,
  type ResponseGuardOutcome,
} from "./response-guard.js";
import { evaluateWithRuntime } from "./runtime-client.js";
import { redactSensitiveText, sanitizeCommandArgs } from "./scan.js";
import { spawnMcpProcess, Utf8LineBuffer } from "./spawn.js";
import { resolveW3cTraceContext, type W3cTraceContext } from "./trace.js";

export interface McpProxyConfig {
  command: string;
  args: string[];
  mode: GuardMode;
  allowRoot?: string;
  runtimeUrl?: string;
  adminToken?: string;
  auditLogPath?: string;
  pinsPath?: string;
  lockfile?: ToolLockfile;
  targetServer?: string;
  captureToolsPath?: string;
  responseMode?: ResponseActionMode;
  maxResponseBytes?: number;
  responseIncludePii?: boolean;
  stdinDrainTimeoutMs?: number;
  toolsListTimeoutMs?: number;
  maxLineBytes?: number;
  quiet?: boolean;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    _meta?: {
      traceparent?: unknown;
      tracestate?: unknown;
      [key: string]: unknown;
    };
  };
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
  result?: {
    tools?: McpToolDefinition[];
    [key: string]: unknown;
  };
  error?: unknown;
}

type PendingToolsCallEntry = string | { toolName: string; trace: W3cTraceContext };

interface UpstreamMessageResult {
  forward: boolean;
  replacementMessage?: unknown;
  toolsCaptured?: number;
  responseToolName?: string;
  responseTrace?: W3cTraceContext;
  responseOutcome?: ResponseGuardOutcome;
  driftViolations: Array<{ toolName: string; status: "DRIFTED" | "UNPINNED" | "AMBIGUOUS"; reason: string }>;
}

type UpstreamConfig = Pick<
  McpProxyConfig,
  | "mode"
  | "captureToolsPath"
  | "targetServer"
  | "responseMode"
  | "maxResponseBytes"
  | "responseIncludePii"
>;

export type PinCheckStatus = "UNCHECKED" | "VERIFIED" | "UNPINNED" | "DRIFTED" | "AMBIGUOUS";

export interface PinVerificationState {
  lockfile: ToolLockfile;
  targetServer?: string;
  driftedTools: Set<string>;
}

export function loadToolLockfile(pinsPath: string): ToolLockfile {
  const resolved = path.resolve(pinsPath);
  const raw = JSON.parse(fs.readFileSync(resolved, "utf8")) as ToolLockfile;
  if (!raw || typeof raw !== "object" || !raw.tools || typeof raw.tools !== "object") {
    throw new Error(`Invalid Boltpin tool lockfile at '${resolved}'`);
  }
  return raw;
}

function findPinnedEntry(
  lockfile: ToolLockfile,
  toolName: string,
  targetServer?: string
): { entry?: ToolLockEntry; ambiguous?: boolean } {
  if (targetServer) {
    const exact = lockfile.tools[`${targetServer}/${toolName}`];
    return { entry: exact };
  }
  const matches = Object.values(lockfile.tools).filter((e) => e.tool_name === toolName);
  if (matches.length === 1) {
    return { entry: matches[0] };
  }
  if (matches.length > 1) {
    return { ambiguous: true };
  }
  return {};
}

export function checkToolCallAgainstPins(
  toolName: string,
  pinState?: PinVerificationState
): { status: PinCheckStatus; verdict?: GuardVerdict } {
  if (!pinState) {
    return { status: "UNCHECKED" };
  }
  if (pinState.driftedTools.has(toolName)) {
    return {
      status: "DRIFTED",
      verdict: {
        decision: "DENY",
        ruleId: "deny_schema_rug_pull",
        reason: `Tool '${toolName}' failed runtime RFC 8785 SHA-256 pin verification (schema drift detected on tools/list).`,
        latencyMs: 0.05,
        source: "local-guardrails",
      },
    };
  }
  const { entry, ambiguous } = findPinnedEntry(pinState.lockfile, toolName, pinState.targetServer);
  if (ambiguous) {
    return {
      status: "AMBIGUOUS",
      verdict: {
        decision: "DENY",
        ruleId: "deny_unpinned_tool",
        reason: `Tool '${toolName}' matches multiple servers in lockfile; specify --server to disambiguate.`,
        latencyMs: 0.05,
        source: "local-guardrails",
      },
    };
  }
  if (!entry) {
    return {
      status: "UNPINNED",
      verdict: {
        decision: "DENY",
        ruleId: "deny_unpinned_tool",
        reason: `Tool '${toolName}' is not present in pinned lockfile (${Object.keys(pinState.lockfile.tools).length} pinned tools).`,
        latencyMs: 0.05,
        source: "local-guardrails",
      },
    };
  }
  return { status: "VERIFIED" };
}

function scanResponsePayload(payload: unknown, config: UpstreamConfig): ResponseGuardOutcome {
  const serialized = JSON.stringify(payload ?? null) ?? "null";
  const bytes = Buffer.byteLength(serialized, "utf8");
  return inspectResponsePayload(
    payload,
    {
      mode: config.responseMode ?? "redact",
      maxScanBytes: config.maxResponseBytes,
      includePii: config.responseIncludePii,
    },
    bytes
  );
}

/**
 * Apply the response firewall decision to a result/error/notification payload.
 * In enforce mode, BLOCK yields a replacement frame (or drops a notification);
 * MUTATED yields a rewritten frame. In observe mode the original frame is forwarded
 * but the outcome is still reported for audit.
 */
function guardResponsePayload(
  payload: unknown,
  kind: "result" | "error" | "notification",
  msg: JsonRpcResponse,
  config: UpstreamConfig,
  responseToolName: string,
  responseTrace?: W3cTraceContext
): UpstreamMessageResult {
  const responseOutcome = scanResponsePayload(payload, config);
  const base = { responseToolName, responseTrace, responseOutcome, driftViolations: [] };

  if (responseOutcome.decision === "ALLOW" || config.mode === "observe") {
    return { forward: true, ...base };
  }

  if (responseOutcome.decision === "MUTATED") {
    if (kind === "error") {
      return {
        forward: false,
        replacementMessage: {
          jsonrpc: msg.jsonrpc ?? "2.0",
          id: msg.id ?? null,
          error: responseOutcome.mutatedValue,
        },
        ...base,
      };
    }
    if (kind === "notification") {
      return {
        forward: false,
        replacementMessage: {
          jsonrpc: msg.jsonrpc ?? "2.0",
          method: "notifications/message",
          params: responseOutcome.mutatedValue,
        },
        ...base,
      };
    }
    return {
      forward: false,
      replacementMessage: {
        jsonrpc: msg.jsonrpc ?? "2.0",
        id: msg.id ?? null,
        result: responseOutcome.mutatedValue,
      },
      ...base,
    };
  }

  const firstMessage =
    responseOutcome.findings[0]?.message ?? "Tool response blocked by Boltpin response firewall.";
  const blockText = `[BOLTPIN RESPONSE FIREWALL BLOCKED] (${responseOutcome.violationCode ?? "RESPONSE_BLOCKED"}): ${firstMessage}`;

  if (kind === "notification") {
    // Server-initiated notification: drop it (fail closed) rather than forwarding secrets.
    return { forward: false, ...base };
  }
  if (kind === "error") {
    return {
      forward: false,
      replacementMessage: {
        jsonrpc: msg.jsonrpc ?? "2.0",
        id: msg.id ?? null,
        error: { code: -32001, message: blockText },
      },
      ...base,
    };
  }
  // BLOCK decision in enforce mode -> valid MCP CallToolResult isError envelope
  return {
    forward: false,
    replacementMessage: {
      jsonrpc: msg.jsonrpc ?? "2.0",
      id: msg.id ?? null,
      result: {
        isError: true,
        content: [{ type: "text", text: blockText }],
      },
    },
    ...base,
  };
}

function inspectSingleUpstreamMessage(
  msg: JsonRpcResponse,
  config: UpstreamConfig,
  pinState?: PinVerificationState,
  pendingToolsCallIds?: Map<string, PendingToolsCallEntry>
): UpstreamMessageResult {
  const idKey = msg.id !== undefined && msg.id !== null ? JSON.stringify(msg.id) : undefined;
  const pendingEntry = idKey ? pendingToolsCallIds?.get(idKey) : undefined;
  const hasError = msg.error !== undefined && msg.error !== null;

  // 1) Correlated tools/call response IDs always get response-firewall inspection,
  //    even when the result happens to contain a `tools` array.
  if (pendingEntry !== undefined && idKey) {
    pendingToolsCallIds?.delete(idKey);
    const toolName = typeof pendingEntry === "string" ? pendingEntry : pendingEntry.toolName;
    const responseTrace = typeof pendingEntry === "string" ? undefined : pendingEntry.trace;
    return guardResponsePayload(
      hasError ? msg.error : (msg.result ?? {}),
      hasError ? "error" : "result",
      msg,
      config,
      toolName,
      responseTrace
    );
  }

  // 2) Server-initiated notifications. Only `notifications/message` carries an arbitrary
  //    log payload; other notifications are control frames and pass through.
  if (typeof msg.method === "string" && msg.method.startsWith("notifications/")) {
    if (msg.method === "notifications/message") {
      return guardResponsePayload(
        msg.params ?? {},
        "notification",
        msg,
        config,
        "notifications/message"
      );
    }
    return { forward: true, driftViolations: [] };
  }

  // 3) Error responses (unmatched IDs): scan error.message/error.data for secrets and injection.
  if (hasError) {
    return guardResponsePayload(msg.error, "error", msg, config, "error");
  }

  // 4) tools/list detection is by request/response method intent (the lockfile gate and
  //    MCP03 analyzer), not merely by the presence of any `tools` field.
  const tools = Array.isArray(msg.result?.tools) ? msg.result.tools : null;
  if (!tools) {
    // 5) Inspect other result payloads (resources/read, prompts, initialize payloads, ...).
    if (msg.result !== undefined) {
      return guardResponsePayload(msg.result, "result", msg, config, "result");
    }
    return { forward: true, driftViolations: [] };
  }

  if (config.captureToolsPath) {
    try {
      fs.mkdirSync(path.dirname(path.resolve(config.captureToolsPath)), { recursive: true });
      fs.writeFileSync(
        config.captureToolsPath,
        `${JSON.stringify(
          {
            version: "1.0.0",
            server: config.targetServer ?? "local-mcp",
            captured_at_rfc3339: new Date().toISOString(),
            tools,
          },
          null,
          2
        )}\n`,
        "utf8"
      );
    } catch {
      // Do not fail stdout pipeline on capture write failure
    }
  }

  if (!pinState) {
    const poisoned = tools
      .map((t) => analyzeToolDefinition(config.targetServer ?? "local-mcp", t))
      .filter((r) => !r.safeToPin);
    if (poisoned.length > 0 && config.mode === "enforce") {
      return {
        forward: false,
        replacementMessage: {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: {
            code: -32001,
            message: `BOLTPIN_MCP03_RESPONSE_POISONING: blocked tools/list (${poisoned.map((p) => p.toolName).join(", ")})`,
            data: {
              poisonedTools: poisoned.map((p) => ({
                toolName: p.toolName,
                severity: p.highestSeverity,
                findings: p.findings,
              })),
            },
          },
        },
        toolsCaptured: tools.length,
        driftViolations: poisoned.map((p) => ({
          toolName: p.toolName,
          status: "UNPINNED" as const,
          reason: `OWASP MCP03 ${p.highestSeverity} finding in tools/list: ${p.findings[0]?.message ?? "poisoned metadata"}`,
        })),
      };
    }
    return { forward: true, toolsCaptured: tools.length, driftViolations: [] };
  }

  const driftViolations: Array<{
    toolName: string;
    status: "DRIFTED" | "UNPINNED" | "AMBIGUOUS";
    reason: string;
  }> = [];

  for (const def of tools) {
    const toolName = typeof def?.name === "string" && def.name.trim() ? def.name.trim() : "<unnamed>";
    const { entry, ambiguous } = findPinnedEntry(pinState.lockfile, toolName, pinState.targetServer);
    if (ambiguous) {
      pinState.driftedTools.add(toolName);
      driftViolations.push({
        toolName,
        status: "AMBIGUOUS",
        reason: `Multiple pinned entries exist for '${toolName}'; pass --server.`,
      });
      continue;
    }
    if (!entry) {
      pinState.driftedTools.add(toolName);
      driftViolations.push({
        toolName,
        status: "UNPINNED",
        reason: `Upstream exposed unpinned shadow tool '${toolName}'.`,
      });
      continue;
    }
    const actualSha = digestToolDefinition(def);
    if (actualSha !== entry.sha256) {
      pinState.driftedTools.add(toolName);
      driftViolations.push({
        toolName,
        status: "DRIFTED",
        reason: `Schema rug pull on '${toolName}': expected sha256=${entry.sha256.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...`,
      });
    } else {
      pinState.driftedTools.delete(toolName);
    }
  }

  if (driftViolations.length > 0 && config.mode === "enforce") {
    return {
      forward: false,
      replacementMessage: {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        error: {
          code: -32001,
          message: `BOLTPIN_SCHEMA_PIN_MISMATCH: blocked tools/list (${driftViolations.map((v) => `${v.toolName}:${v.status}`).join(", ")})`,
          data: { violations: driftViolations },
        },
      },
      toolsCaptured: tools.length,
      driftViolations,
    };
  }

  return { forward: true, toolsCaptured: tools.length, driftViolations };
}

export function inspectUpstreamStdoutLine(
  rawLine: string,
  config: UpstreamConfig,
  pinState?: PinVerificationState,
  pendingToolsCallIds?: Map<string, PendingToolsCallEntry>
): {
  forward: boolean;
  replacementLine?: string;
  toolsCaptured?: number;
  responseToolName?: string;
  responseTrace?: W3cTraceContext;
  responseOutcome?: ResponseGuardOutcome;
  responseEvents?: Array<{
    toolName?: string;
    trace?: W3cTraceContext;
    outcome: ResponseGuardOutcome;
  }>;
  driftViolations: Array<{ toolName: string; status: "DRIFTED" | "UNPINNED" | "AMBIGUOUS"; reason: string }>;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLine);
  } catch {
    return { forward: true, driftViolations: [] };
  }

  const isBatch = Array.isArray(parsed);
  const items: unknown[] = isBatch ? (parsed as unknown[]) : [parsed];
  const results: UpstreamMessageResult[] = items.map((item) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      return { forward: true, driftViolations: [] };
    }
    return inspectSingleUpstreamMessage(
      item as JsonRpcResponse,
      config,
      pinState,
      pendingToolsCallIds
    );
  });

  const forward = results.every((result) => result.forward);
  const driftViolations = results.flatMap((result) => result.driftViolations);
  const toolsCaptured = results.reduce((total, result) => total + (result.toolsCaptured ?? 0), 0);
  const responseEvents = results
    .filter(
      (result): result is UpstreamMessageResult & { responseOutcome: ResponseGuardOutcome } =>
        result.responseOutcome !== undefined
    )
    .map((result) => ({
      toolName: result.responseToolName,
      trace: result.responseTrace,
      outcome: result.responseOutcome,
    }));
  const firstResponse = responseEvents[0];

  const outcome: {
    forward: boolean;
    replacementLine?: string;
    toolsCaptured?: number;
    responseToolName?: string;
    responseTrace?: W3cTraceContext;
    responseOutcome?: ResponseGuardOutcome;
    responseEvents?: Array<{
      toolName?: string;
      trace?: W3cTraceContext;
      outcome: ResponseGuardOutcome;
    }>;
    driftViolations: Array<{
      toolName: string;
      status: "DRIFTED" | "UNPINNED" | "AMBIGUOUS";
      reason: string;
    }>;
  } = {
    forward,
    responseToolName: firstResponse?.toolName,
    responseTrace: firstResponse?.trace,
    responseOutcome: firstResponse?.outcome,
    responseEvents,
    driftViolations,
  };
  if (toolsCaptured > 0) outcome.toolsCaptured = toolsCaptured;

  if (!forward) {
    const replacementItems = results.map((result, index) =>
      result.forward ? items[index] : result.replacementMessage
    );
    if (isBatch) {
      // Preserve forwarded frames, replace blocked frames, and drop withheld notifications.
      outcome.replacementLine = JSON.stringify(
        replacementItems.filter((item) => item !== undefined)
      );
    } else {
      const single = replacementItems[0];
      if (single !== undefined) {
        outcome.replacementLine = JSON.stringify(single);
      }
    }
  }

  return outcome;
}

export async function inspectJsonRpcMessage(
  rawLine: string,
  config: Pick<McpProxyConfig, "mode" | "allowRoot" | "runtimeUrl" | "adminToken" | "targetServer">,
  pinState?: PinVerificationState
): Promise<{
  forward: boolean;
  blockedResponse?: string;
  verdict?: GuardVerdict;
  toolName?: string;
  pinStatus?: PinCheckStatus;
  telemetry?: ReturnType<typeof extractInvocationTelemetry>;
  traceContext?: W3cTraceContext;
}> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLine);
  } catch {
    return { forward: true };
  }

  // Handle JSON-RPC 2.0 batch arrays so attackers cannot bypass guardrails using [ { method: "tools/call" } ]
  const requests: JsonRpcRequest[] = Array.isArray(parsed)
    ? parsed.filter((item): item is JsonRpcRequest => Boolean(item && typeof item === "object"))
    : parsed && typeof parsed === "object"
      ? [parsed as JsonRpcRequest]
      : [];

  let lastVerdict: GuardVerdict | undefined;
  let lastToolName: string | undefined;
  let lastPinStatus: PinCheckStatus | undefined;
  let lastTelemetry: ReturnType<typeof extractInvocationTelemetry> | undefined;
  let lastTrace: W3cTraceContext | undefined;

  for (const msg of requests) {
    if (msg.method !== "tools/call") {
      continue;
    }

    const toolName = typeof msg.params?.name === "string" ? msg.params.name : "unknown_tool";
    const toolArgs =
      msg.params?.arguments && typeof msg.params.arguments === "object"
        ? msg.params.arguments
        : undefined;
    const trace = resolveW3cTraceContext({
      metaTraceparent: msg.params?._meta?.traceparent,
      tracestate: msg.params?._meta?.tracestate,
    });

    const telemetry = extractInvocationTelemetry(toolName, toolArgs);
    const pinCheck = checkToolCallAgainstPins(toolName, pinState);

    let verdict: GuardVerdict;
    if (pinCheck.verdict) {
      verdict = pinCheck.verdict;
    } else if (config.runtimeUrl) {
      verdict = await evaluateWithRuntime(toolName, toolArgs, {
        runtimeUrl: config.runtimeUrl,
        adminToken: config.adminToken,
        traceparent: trace.traceparent,
        tracestate: trace.tracestate,
      });
    } else {
      verdict = evaluateDefaultGuardrails(toolName, toolArgs, {
        allowRoot: config.allowRoot,
      });
    }

    lastVerdict = verdict;
    lastToolName = toolName;
    lastPinStatus = pinCheck.status;
    lastTelemetry = telemetry;
    lastTrace = trace;

    if (verdict.decision === "DENY" && config.mode === "enforce") {
      const blockedPayload =
        msg.id !== undefined && msg.id !== null
          ? JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: {
                isError: true,
                content: [
                  {
                    type: "text",
                    text: `[BOLTPIN GUARDRAIL BLOCKED] (${verdict.ruleId}, ${verdict.latencyMs}ms): ${verdict.reason}`,
                  },
                ],
              },
            })
          : undefined;

      return {
        forward: false,
        blockedResponse: blockedPayload,
        verdict,
        toolName,
        pinStatus: pinCheck.status,
        telemetry,
        traceContext: trace,
      };
    }
  }

  return {
    forward: true,
    verdict: lastVerdict,
    toolName: lastToolName,
    pinStatus: lastPinStatus,
    telemetry: lastTelemetry,
    traceContext: lastTrace,
  };
}

export function runStdioMcpProxy(
  config: McpProxyConfig,
  io: {
    stdin?: Readable;
    stdout?: Writable;
    stderr?: Writable;
    signal?: AbortSignal;
    onExit?: (code: number) => void;
  } = {}
): ChildProcess {
  const inStream = io.stdin ?? process.stdin;
  const outStream = io.stdout ?? process.stdout;
  const errStream = io.stderr ?? process.stderr;

  const lockfile = config.lockfile ?? (config.pinsPath ? loadToolLockfile(config.pinsPath) : undefined);
  const pinState: PinVerificationState | undefined = lockfile
    ? {
        lockfile,
        targetServer: config.targetServer,
        driftedTools: new Set<string>(),
      }
    : undefined;

  const child = spawnMcpProcess(config.command, config.args);
  const stdinBuf = new Utf8LineBuffer(config.maxLineBytes);
  const stdoutBuf = new Utf8LineBuffer(config.maxLineBytes);

  // Track in-flight tools/list requests so pipelined tools/call messages cannot race ahead
  // of schema pin / rug-pull detection (TOCTOU prevention), plus in-flight tools/call IDs
  // for response-path firewall correlation.
  const pendingToolsList = new Map<string, { promise: Promise<void>; resolve: () => void }>();
  const pendingToolsCallIds = new Map<string, PendingToolsCallEntry>();
  const pendingRequestIds = new Set<string>();
  let childExited = false;
  let pinGateTimedOut = false;
  let onPendingRequestsDrained: (() => void) | null = null;
  const maybeNotifyDrained = () => {
    if ((childExited || pendingRequestIds.size === 0) && onPendingRequestsDrained) {
      const cb = onPendingRequestsDrained;
      onPendingRequestsDrained = null;
      cb();
    }
  };
  const registerPendingToolCalls = (rawLine: string, fallbackTrace?: W3cTraceContext) => {
    try {
      const parsed = JSON.parse(rawLine) as JsonRpcRequest | JsonRpcRequest[];
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        if (item && item.id !== undefined && item.id !== null && item.method) {
          pendingRequestIds.add(JSON.stringify(item.id));
        }
        if (item?.method === "tools/call" && item.id !== undefined && item.id !== null) {
          const toolName =
            typeof item.params?.name === "string" ? item.params.name : "unknown_tool";
          const trace =
            fallbackTrace ??
            resolveW3cTraceContext({
              metaTraceparent: item.params?._meta?.traceparent,
              tracestate: item.params?._meta?.tracestate,
            });
          pendingToolsCallIds.set(JSON.stringify(item.id), { toolName, trace });
        }
      }
    } catch {
      // Ignore parse errors
    }
  };
  const resolveAllPendingToolsList = () => {
    for (const entry of pendingToolsList.values()) {
      entry.resolve();
    }
    pendingToolsList.clear();
  };
  const registerPendingToolsList = (rawLine: string) => {
    if (!pinState) return;
    try {
      const parsed = JSON.parse(rawLine) as JsonRpcRequest | JsonRpcRequest[];
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        if (item?.method === "tools/list" && item.id !== undefined && item.id !== null) {
          const key = JSON.stringify(item.id);
          if (!pendingToolsList.has(key)) {
            let resolveFn!: () => void;
            const promise = new Promise<void>((res) => {
              resolveFn = res;
            });
            pendingToolsList.set(key, { promise, resolve: resolveFn });
          }
        }
      }
    } catch {
      // Ignore non-JSON lines
    }
  };
  const settlePendingToolsListFromResponse = (rawLine: string) => {
    try {
      const parsed = JSON.parse(rawLine) as JsonRpcResponse | JsonRpcResponse[];
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        if (item && item.id !== undefined && item.id !== null) {
          const key = JSON.stringify(item.id);
          pendingRequestIds.delete(key);
          const pending = pendingToolsList.get(key);
          if (pending) {
            pendingToolsList.delete(key);
            pending.resolve();
          }
        }
      }
      maybeNotifyDrained();
    } catch {
      // Ignore parse errors
    }
  };
  const lineContainsToolCall = (rawLine: string): boolean => {
    if (!rawLine.includes("tools/call")) return false;
    try {
      const parsed = JSON.parse(rawLine) as JsonRpcRequest | JsonRpcRequest[];
      const items = Array.isArray(parsed) ? parsed : [parsed];
      return items.some((item) => item?.method === "tools/call");
    } catch {
      return false;
    }
  };

  const log = (line: string) => {
    if (!config.quiet) {
      errStream.write(`${line}\n`);
    }
  };

  const writeAudit = (entry: Record<string, unknown>) => {
    if (!config.auditLogPath) return;
    try {
      fs.mkdirSync(path.dirname(path.resolve(config.auditLogPath)), { recursive: true });
      fs.appendFileSync(config.auditLogPath, `${JSON.stringify(entry)}\n`, "utf8");
    } catch {
      // Do not crash stdio proxy on audit disk write failure
    }
  };

  log(
    `[boltpin] mode=${config.mode} engine=${config.runtimeUrl ?? "local-guardrails"}${pinState ? ` pins=${Object.keys(pinState.lockfile.tools).length}` : ""} wrapping: ${redactSensitiveText(config.command)}${config.args.length > 0 ? ` ${sanitizeCommandArgs(config.args).args.join(" ")}` : ""}`
  );

  const failClosedStdio = (message: string) => {
    if (childExited) return;
    childExited = true;
    maybeNotifyDrained();
    resolveAllPendingToolsList();
    errStream.write(`[boltpin] fail-closed: ${message}\n`);
    try {
      child.kill("SIGKILL");
    } catch {
      // Child may already be gone.
    }
    if (io.onExit) {
      io.onExit(1);
    } else {
      process.exit(1);
    }
  };

  // Inspect upstream stdout NDJSON lines safely (lossless UTF-8 buffering)
  const handleStdoutLines = (lines: string[]) => {
    for (const line of lines) {
      if (!line) {
        outStream.write("\n");
        continue;
      }
      const checked = inspectUpstreamStdoutLine(line, config, pinState, pendingToolsCallIds);
      if (checked.driftViolations.length > 0) {
        for (const v of checked.driftViolations) {
          log(`[boltpin] PIN_${v.status} tool=${v.toolName}: ${v.reason}`);
          writeAudit({
            timestamp: new Date().toISOString(),
            mode: config.mode,
            event: "tools/list",
            tool: v.toolName,
            decision: "DENY",
            enforcedBlock: !checked.forward,
            ruleId: v.status === "DRIFTED" ? "deny_schema_rug_pull" : "deny_unpinned_tool",
            reason: v.reason,
            pinStatus: v.status,
          });
        }
      }
      const responseEvents =
        checked.responseEvents ??
        (checked.responseOutcome
          ? [
              {
                toolName: checked.responseToolName,
                trace: checked.responseTrace,
                outcome: checked.responseOutcome,
              },
            ]
          : []);
      for (const event of responseEvents) {
        const ro = event.outcome;
        if (ro.decision === "ALLOW") continue;
        const isOversized = ro.violationCode === "RESPONSE_OVERSIZED_FAIL_CLOSED";
        const auditDecision =
          config.mode === "observe"
            ? ro.decision === "BLOCK"
              ? isOversized
                ? "WOULD_BLOCK_OVERSIZED"
                : "WOULD_BLOCK"
              : config.responseMode === "annotate"
                ? "WOULD_ANNOTATE"
                : "WOULD_REDACT"
            : ro.decision;
        log(
          `[boltpin] RESPONSE_${auditDecision} tool=${event.toolName ?? "unknown"} rule=${ro.violationCode ?? "RESPONSE_GUARD"} redactions=${ro.redactionCount} bytes=${ro.scannedBytes}`
        );
        writeAudit({
          timestamp: new Date().toISOString(),
          mode: config.mode,
          event: "tools/call_response",
          tool: event.toolName ?? "unknown",
          decision: auditDecision,
          enforcedBlock: ro.decision === "BLOCK" && config.mode === "enforce",
          ruleId: ro.violationCode ?? "RESPONSE_GUARD",
          redactionCount: ro.redactionCount,
          scannedBytes: ro.scannedBytes,
          traceId: event.trace?.traceId,
          spanId: event.trace?.spanId,
          parentSpanId: event.trace?.parentSpanId,
          findings: ro.findings.map((f) => ({
            ruleId: f.ruleId,
            severity: f.severity,
            fieldPath: f.fieldPath,
            count: f.count,
          })),
        });
      }
      if (checked.forward) {
        outStream.write(`${line}\n`);
      } else if (checked.replacementLine) {
        outStream.write(`${checked.replacementLine}\n`);
      }
      settlePendingToolsListFromResponse(line);
    }
  };

  child.stdout?.on("data", (chunk: Buffer) => {
    try {
      handleStdoutLines(stdoutBuf.push(chunk));
    } catch (err) {
      failClosedStdio(err instanceof Error ? err.message : String(err));
    }
  });
  child.stdout?.on("end", () => {
    try {
      handleStdoutLines(stdoutBuf.flush());
    } catch (err) {
      failClosedStdio(err instanceof Error ? err.message : String(err));
    }
  });

  // Forward upstream stderr -> client stderr
  child.stderr?.on("data", (chunk: Buffer) => {
    errStream.write(chunk);
  });

  const buildFailClosedResponse = (
    rawLine: string,
    ruleId: string,
    reason: string
  ): string | undefined => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      return undefined;
    }
    const items: unknown[] = Array.isArray(parsed) ? parsed : [parsed];
    const frames = items.map((item) => {
      if (
        item &&
        typeof item === "object" &&
        (item as JsonRpcRequest).method === "tools/call" &&
        (item as JsonRpcRequest).id !== undefined &&
        (item as JsonRpcRequest).id !== null
      ) {
        return {
          jsonrpc: "2.0",
          id: (item as JsonRpcRequest).id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `[BOLTPIN GUARDRAIL BLOCKED] (${ruleId}): ${reason}`,
              },
            ],
          },
        };
      }
      return item;
    });
    if (!Array.isArray(parsed)) {
      return parsed && typeof parsed === "object" && (parsed as JsonRpcRequest).method === "tools/call"
        ? JSON.stringify(frames[0])
        : undefined;
    }
    const toolFrames = frames.filter(
      (_frame, index) => (items[index] as JsonRpcRequest | undefined)?.method === "tools/call"
    );
    return JSON.stringify(toolFrames);
  };

  // Serialize stdin line processing sequentially to preserve request ordering cleanly
  let stdinQueue: Promise<void> = Promise.resolve();
  const processStdinLine = async (line: string) => {
    if (!line.trim()) return;
    try {
      if (pinState && pendingToolsList.size > 0 && lineContainsToolCall(line)) {
        const timeoutMs = config.toolsListTimeoutMs ?? 10_000;
        let timedOut = false;
        let timer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          Promise.all([...pendingToolsList.values()].map((entry) => entry.promise)),
          new Promise<void>((resolve) => {
            timer = setTimeout(() => {
              timedOut = true;
              resolve();
            }, timeoutMs);
          }),
        ]);
        if (timer) clearTimeout(timer);
        if (timedOut) {
          pinGateTimedOut = true;
          log(
            `[boltpin] fail-closed: tools/list pin gate timed out after ${timeoutMs}ms`
          );
        }
      }

      if (pinGateTimedOut && lineContainsToolCall(line) && config.mode === "enforce") {
        const blocked = buildFailClosedResponse(
          line,
          "fail_closed_tools_list_timeout",
          "upstream tools/list did not complete before the pin gate timeout."
        );
        if (blocked) {
          writeAudit({
            timestamp: new Date().toISOString(),
            mode: config.mode,
            event: "tools/call",
            decision: "DENY",
            enforcedBlock: true,
            ruleId: "fail_closed_tools_list_timeout",
          });
          outStream.write(`${blocked}\n`);
          return;
        }
      }

      registerPendingToolsList(line);
      const result = await inspectJsonRpcMessage(line, config, pinState);

      if (result.verdict && result.toolName) {
        const statusLabel =
          result.verdict.decision === "DENY"
            ? config.mode === "observe"
              ? "WOULD_BLOCK"
              : "BLOCKED"
            : "ALLOW";

        log(
          `[boltpin] ${statusLabel} tool=${result.toolName} rule=${result.verdict.ruleId} pin=${result.pinStatus ?? "UNCHECKED"} latency=${result.verdict.latencyMs}ms source=${result.verdict.source}`
        );

        writeAudit({
          timestamp: new Date().toISOString(),
          mode: config.mode,
          tool: result.toolName,
          decision: result.verdict.decision,
          enforcedBlock: !result.forward,
          ruleId: result.verdict.ruleId,
          reason: result.verdict.reason,
          latencyMs: result.verdict.latencyMs,
          source: result.verdict.source,
          pinStatus: result.pinStatus,
          traceId: result.traceContext?.traceId,
          spanId: result.traceContext?.spanId,
          parentSpanId: result.traceContext?.parentSpanId,
          traceparent: result.traceContext?.traceparent,
          ...(result.telemetry ? result.telemetry : {}),
        });
      }

      if (result.forward) {
        registerPendingToolCalls(line, result.traceContext);
        child.stdin?.write(`${line}\n`);
      } else if (result.blockedResponse) {
        outStream.write(`${result.blockedResponse}\n`);
      }
    } catch (err) {
      // A single malformed/failed line must never poison the serialized queue. Fail closed:
      // never forward an uninspected tool call upstream.
      const message = redactSensitiveText(err instanceof Error ? err.message : String(err));
      log(`[boltpin] fail-closed: error processing client request line: ${message}`);
      if (lineContainsToolCall(line)) {
        const blocked = buildFailClosedResponse(
          line,
          "fail_closed_request_processing",
          `request could not be inspected: ${message}`
        );
        if (blocked) {
          writeAudit({
            timestamp: new Date().toISOString(),
            mode: config.mode,
            event: "tools/call",
            decision: "DENY",
            enforcedBlock: true,
            ruleId: "fail_closed_request_processing",
            reason: message,
          });
          outStream.write(`${blocked}\n`);
        }
      }
    }
  };

  const enqueueLines = (lines: string[]) => {
    for (const line of lines) {
      stdinQueue = stdinQueue.then(() => processStdinLine(line)).catch((err) => {
        // processStdinLine handles its own errors; this guards the queue invariant.
        log(
          `[boltpin] fail-closed: stdin queue error: ${redactSensitiveText(
            err instanceof Error ? err.message : String(err)
          )}`
        );
      });
    }
  };

  inStream.on("data", (chunk: Buffer | string) => {
    try {
      enqueueLines(stdinBuf.push(chunk));
    } catch (err) {
      failClosedStdio(err instanceof Error ? err.message : String(err));
    }
  });
  inStream.on("end", () => {
    enqueueLines(stdinBuf.flush());
    stdinQueue = stdinQueue.then(async () => {
      if (!childExited && pendingRequestIds.size > 0) {
        const drainTimeoutMs = config.stdinDrainTimeoutMs ?? 5000;
        await new Promise<void>((resolve) => {
          let settled = false;
          const finishDrain = () => {
            if (settled) return;
            settled = true;
            clearTimeout(drainTimer);
            if (onPendingRequestsDrained === finishDrain) {
              onPendingRequestsDrained = null;
            }
            resolve();
          };
          const drainTimer = setTimeout(finishDrain, drainTimeoutMs);
          onPendingRequestsDrained = finishDrain;
          if (childExited || pendingRequestIds.size === 0) {
            finishDrain();
          }
        });
      }
      child.stdin?.end();
    });
  });

  const onAbort = () => {
    log("[boltpin] Kill switch / AbortSignal triggered; terminating upstream MCP server immediately");
    childExited = true;
    maybeNotifyDrained();
    inStream.pause();
    child.stdin?.destroy();
    child.kill("SIGKILL");
  };

  if (io.signal) {
    if (io.signal.aborted) {
      onAbort();
    } else {
      io.signal.addEventListener("abort", onAbort, { once: true });
    }
  }

  child.on("error", (err) => {
    childExited = true;
    maybeNotifyDrained();
    io.signal?.removeEventListener("abort", onAbort);
    resolveAllPendingToolsList();
    errStream.write(`[boltpin] Failed to spawn upstream MCP server: ${err.message}\n`);
    if (io.onExit) {
      io.onExit(1);
    } else {
      process.exit(1);
    }
  });

  child.on("close", (code) => {
    childExited = true;
    maybeNotifyDrained();
    io.signal?.removeEventListener("abort", onAbort);
    resolveAllPendingToolsList();
    const exitCode = code ?? 0;
    if (io.onExit) {
      io.onExit(exitCode);
    } else {
      process.exit(exitCode);
    }
  });

  return child;
}
