// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import crypto from "node:crypto";

export interface W3cTraceContext {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  traceparent: string;
  tracestate?: string;
}

const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const MAX_TRACESTATE_LEN = 512;

export function parseW3cTraceparent(raw: unknown): {
  version: string;
  traceId: string;
  spanId: string;
  flags: string;
} | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed.length !== 55) return null;
  const match = TRACEPARENT_RE.exec(trimmed);
  if (!match) return null;
  const version = match[1];
  const traceId = match[2];
  const spanId = match[3];
  const flags = match[4];
  if (!version || !traceId || !spanId || !flags) return null;
  if (version === "ff") return null;
  if (/^0+$/.test(traceId) || /^0+$/.test(spanId)) return null;
  return { version, traceId, spanId, flags };
}

export function sanitizeTracestate(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  let cleaned = "";
  for (const ch of raw) {
    const code = ch.charCodeAt(0);
    if (code >= 0x20 && code !== 0x7f) {
      cleaned += ch;
    }
    if (cleaned.length >= MAX_TRACESTATE_LEN) break;
  }
  const trimmed = cleaned.trim();
  return trimmed ? trimmed : undefined;
}

function randomNonZeroHex(bytes: number): string {
  while (true) {
    const hex = crypto.randomBytes(bytes).toString("hex");
    if (!/^0+$/.test(hex)) {
      return hex;
    }
  }
}

/**
 * Resolves W3C traceparent using deterministic precedence:
 *   1. Explicit HTTP/runtime `traceparent`
 *   2. MCP JSON-RPC `params._meta.traceparent`
 *   3. Newly generated root traceparent on missing/malformed inputs
 */
export function resolveW3cTraceContext(opts: {
  headerTraceparent?: unknown;
  metaTraceparent?: unknown;
  tracestate?: unknown;
} = {}): W3cTraceContext {
  const parent =
    parseW3cTraceparent(opts.headerTraceparent) ?? parseW3cTraceparent(opts.metaTraceparent);
  const traceId = parent ? parent.traceId : randomNonZeroHex(16);
  const parentSpanId = parent ? parent.spanId : undefined;
  const spanId = randomNonZeroHex(8);
  const flags = parent ? parent.flags : "01";
  const tracestate = sanitizeTracestate(opts.tracestate);
  return {
    traceId,
    spanId,
    parentSpanId,
    traceparent: `00-${traceId}-${spanId}-${flags}`,
    tracestate,
  };
}
