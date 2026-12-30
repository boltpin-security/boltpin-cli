// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import path from "node:path";
import { performance } from "node:perf_hooks";

export type GuardMode = "enforce" | "observe";

export interface GuardVerdict {
  decision: "ALLOW" | "DENY";
  ruleId: string;
  reason: string;
  latencyMs: number;
  source: "local-guardrails" | "extmcp-runtime";
}

export interface GuardOptions {
  allowRoot?: string;
}

/**
 * Verbs that are destructive or privilege-escalating when they begin a statement.
 * Only the *first* significant keyword of a statement is checked so that identifiers
 * such as `call` in `SELECT * FROM call` are not mistaken for a `CALL` statement.
 */
const DESTRUCTIVE_FIRST_KEYWORDS = new Set([
  "DROP",
  "TRUNCATE",
  "ALTER",
  "GRANT",
  "REVOKE",
  "EXEC",
  "EXECUTE",
  "CALL",
  "COPY",
  "CREATE",
  "REPLACE",
  "ATTACH",
  "DETACH",
  "DO",
]);

const WRITE_SQL_VERBS = new Set(["INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT"]);

/** CTE bodies (`WITH x AS (DELETE ...)`) and trailing mutating statements (`... ) DELETE ...`). */
const CTE_WRITE_PATTERN =
  /(?:\(\s*|\)\s*)(?:INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|TRUNCATE|CREATE|REPLACE)\b/i;
/** `SELECT ... INTO OUTFILE/DUMPFILE` (and any `SELECT ... INTO` target in standalone mode). */
const SELECT_INTO_OUTFILE_PATTERN = /\bINTO\s+(?:OUTFILE|DUMPFILE)\b/i;
const SELECT_INTO_PATTERN = /\bINTO\b/i;

const SENSITIVE_PATH_PATTERNS: RegExp[] = [
  /(^|\/)etc\/(passwd|shadow|sudoers|hosts)(\/|$)/i,
  /(^|\/)\.ssh(\/|$)/i,
  /(^|\/)\.aws\/credentials$/i,
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)windows\/system32\/config\/(sam|system|security)/i,
];

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "100.100.100.200",
  "fd00:ec2::254",
]);

const SQL_ARG_KEYS = new Set([
  "query",
  "q",
  "query_string",
  "querystring",
  "sql",
  "sql_query",
  "sqlquery",
  "sql_statement",
  "sql_text",
  "sqltext",
  "raw_query",
  "statement",
  "stmt",
  "command",
  "cmd",
  "script",
  "script_text",
]);

const PATH_ARG_KEYS = new Set([
  "path",
  "paths",
  "file",
  "files",
  "filepath",
  "file_path",
  "filename",
  "file_name",
  "dir",
  "directory",
  "directories",
  "dest",
  "destination",
  "target",
  "target_path",
  "src",
  "source",
  "source_path",
  "input",
  "input_path",
  "output",
  "output_path",
  "location",
  "folder",
  "folders",
  "relative_path",
]);

const URL_ARG_KEYS = new Set([
  "url",
  "urls",
  "uri",
  "uris",
  "endpoint",
  "endpoints",
  "href",
  "host",
  "hostname",
  "target_url",
  "remote_url",
  "base_url",
  "webhook",
  "callback",
  "link",
  "links",
  "address",
]);

const SENSITIVE_ARG_KEY =
  /^(password|passwd|pwd|secret|token|api_?key|authorization|auth|credential|private_?key|cookie)$/i;

/**
 * Deterministic single-pass SQL pre-processor for the zero-dependency CLI.
 *
 * This is intentionally *clause/token* analysis, not a full AST. It:
 *  - unwraps MySQL executable comments (`/*! ... *\/`) so their content is inspected,
 *  - strips ordinary block comments, `--` and `#` line comments (except Postgres `#>` JSON ops),
 *  - blanks single/double/backtick-quoted literals and `$tag$...$tag$` bodies.
 *
 * Full dialect AST parsing (`sqlparser`) and DNS-pinned redirect SSRF enforcement run only
 * when delegating via `--runtime-url` to the Rust `extmcp-runtime`.
 */
function stripSqlCommentsAndLiterals(sql: string): string {
  let out = "";
  let i = 0;
  const n = sql.length;

  while (i < n) {
    const c = sql[i]!;
    const next = i + 1 < n ? sql[i + 1] : "";

    if (c === "/" && next === "*") {
      if (sql[i + 2] === "!") {
        // MySQL conditional/versioned executable comment: keep the body, drop the markers.
        let bodyStart = i + 3;
        while (bodyStart < n && sql[bodyStart]! >= "0" && sql[bodyStart]! <= "9") bodyStart += 1;
        const end = sql.indexOf("*/", bodyStart);
        if (end === -1) {
          out += ` ${sql.slice(bodyStart)} `;
          i = n;
        } else {
          out += ` ${sql.slice(bodyStart, end)} `;
          i = end + 2;
        }
        continue;
      }
      // Ordinary block comment.
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
      out += " ";
      continue;
    }

    if ((c === "-" && next === "-") || (c === "#" && next !== ">")) {
      let j = i;
      while (j < n && sql[j] !== "\n" && sql[j] !== "\r") j += 1;
      i = j;
      out += " ";
      continue;
    }

    if (c === "'" || c === '"' || c === "`") {
      const quote = c;
      let j = i + 1;
      while (j < n) {
        if (sql[j] === "\\" && quote !== "`") {
          j += 2;
          continue;
        }
        if (sql[j] === quote) {
          if (j + 1 < n && sql[j + 1] === quote) {
            j += 2;
            continue;
          }
          j += 1;
          break;
        }
        j += 1;
      }
      i = j;
      out += " '' ";
      continue;
    }

    if (c === "$") {
      const tagMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (tagMatch) {
        const tag = tagMatch[0];
        const end = sql.indexOf(tag, i + tag.length);
        i = end === -1 ? n : end + tag.length;
        out += " '' ";
        continue;
      }
    }

    out += c;
    i += 1;
  }

  return out;
}

/**
 * Strip `EXPLAIN [ (options) ] [ANALYZE|VERBOSE ...]` so the underlying statement is
 * classified (e.g. `EXPLAIN ANALYZE DELETE ...` is treated as a DELETE).
 */
function unwrapExplain(statement: string): { text: string; isExplain: boolean } {
  let text = statement.trim();
  if (!/^EXPLAIN\b/i.test(text)) {
    return { text, isExplain: false };
  }
  text = text.replace(/^EXPLAIN\b/i, "").trim();
  text = text.replace(/^\((?:[^()]|\([^()]*\))*\)/, "").trim();
  let previous = "";
  while (previous !== text) {
    previous = text;
    text = text.replace(/^(?:ANALYZE|ANALYSE|VERBOSE)\b/i, "").trim();
  }
  return { text, isExplain: true };
}

function firstKeyword(statement: string): string | undefined {
  const match = /^[\s(]*([A-Za-z_][A-Za-z0-9_]*)/.exec(statement);
  return match?.[1] ? match[1].toUpperCase() : undefined;
}

function blockDestructiveVerb(verb: string): { ruleId: string; reason: string } {
  return {
    ruleId: "deny_destructive_ddl",
    reason: `SQL guardrail blocked destructive/privileged verb '${verb}' in tool arguments.`,
  };
}

interface SqlAnalysis {
  blocked: { ruleId: string; reason: string } | null;
  classification: "none" | "readonly" | "write" | "destructive";
  statementCount: number;
}

function analyzeSql(sql: string): SqlAnalysis {
  const statements = stripSqlCommentsAndLiterals(sql)
    .split(";")
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0);

  let classification: SqlAnalysis["classification"] = statements.length === 0 ? "none" : "readonly";

  for (const rawStatement of statements) {
    const { text, isExplain } = unwrapExplain(rawStatement);
    if (!text) continue;
    const first = firstKeyword(text);
    if (!first) continue;

    if (DESTRUCTIVE_FIRST_KEYWORDS.has(first)) {
      return {
        blocked: blockDestructiveVerb(first),
        classification: "destructive",
        statementCount: statements.length,
      };
    }

    if (isExplain && WRITE_SQL_VERBS.has(first)) {
      return {
        blocked: {
          ruleId: "deny_destructive_ddl",
          reason: `SQL guardrail blocked EXPLAIN of mutating statement '${first}' in tool arguments.`,
        },
        classification: "destructive",
        statementCount: statements.length,
      };
    }

    if (first === "WITH") {
      if (CTE_WRITE_PATTERN.test(text)) {
        return {
          blocked: {
            ruleId: "deny_destructive_ddl",
            reason: "SQL guardrail blocked writable common table expression (CTE) in tool arguments.",
          },
          classification: "destructive",
          statementCount: statements.length,
        };
      }
      if (SELECT_INTO_OUTFILE_PATTERN.test(text)) {
        return {
          blocked: {
            ruleId: "deny_destructive_ddl",
            reason: "SQL guardrail blocked SELECT ... INTO file/table in tool arguments.",
          },
          classification: "destructive",
          statementCount: statements.length,
        };
      }
    }

    if (first === "SELECT" && SELECT_INTO_PATTERN.test(text)) {
      return {
        blocked: {
          ruleId: "deny_destructive_ddl",
          reason: "SQL guardrail blocked SELECT ... INTO statement in tool arguments.",
        },
        classification: "destructive",
        statementCount: statements.length,
      };
    }

    if (WRITE_SQL_VERBS.has(first)) {
      if (statements.length > 1) {
        return {
          blocked: {
            ruleId: "deny_destructive_ddl",
            reason: `SQL guardrail blocked multi-statement write query ('${first}') in tool arguments.`,
          },
          classification: "destructive",
          statementCount: statements.length,
        };
      }
      if ((first === "DELETE" || first === "UPDATE") && !/\bWHERE\b/i.test(text)) {
        return {
          blocked: {
            ruleId: "deny_destructive_ddl",
            reason:
              first === "DELETE"
                ? "SQL guardrail blocked unqualified DELETE without a WHERE clause."
                : "SQL guardrail blocked unqualified UPDATE without a WHERE clause.",
          },
          classification: "destructive",
          statementCount: statements.length,
        };
      }
      // A write verb lifts the whole invocation to at least `write`.
      // (Destructive statements returned above, so this cannot regress to readonly.)
      classification = "write";
    }
  }

  return { blocked: null, classification, statementCount: statements.length };
}

function inspectSqlValue(sql: string): { ruleId: string; reason: string } | null {
  return analyzeSql(sql).blocked;
}

function decodeIterative(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function inspectPathValue(
  rawPath: string,
  allowRoot?: string
): { ruleId: string; reason: string } | null {
  if (rawPath.includes("\0") || rawPath.includes("%00")) {
    return {
      ruleId: "deny_path_traversal",
      reason: "Filesystem guardrail blocked null byte in path argument.",
    };
  }

  const decoded = decodeIterative(rawPath).replace(/\\/g, "/");
  const segments = decoded.split("/");
  if (segments.some((seg) => seg === "..")) {
    return {
      ruleId: "deny_path_traversal",
      reason: `Filesystem guardrail blocked parent-directory traversal ('..') in path '${rawPath}'.`,
    };
  }

  for (const pat of SENSITIVE_PATH_PATTERNS) {
    if (pat.test(decoded)) {
      return {
        ruleId: "deny_path_traversal",
        reason: `Filesystem guardrail blocked access to sensitive system/credential path '${rawPath}'.`,
      };
    }
  }

  if (allowRoot) {
    const resolvedRoot = path.resolve(allowRoot);
    const resolvedTarget = path.resolve(resolvedRoot, decoded);
    const rel = path.relative(resolvedRoot, resolvedTarget);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      return {
        ruleId: "deny_path_traversal",
        reason: `Filesystem guardrail blocked path '${rawPath}' outside allowed root '${resolvedRoot}'.`,
      };
    }
  }

  return null;
}

function parseIpv4Int(host: string): number | null {
  // Dotted decimal or single integer/hex/octal IPv4 normalized to 32-bit int
  if (/^\d+$/.test(host)) {
    const n = Number(host);
    return Number.isInteger(n) && n >= 0 && n <= 0xffffffff ? n >>> 0 : null;
  }
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const n = Number.parseInt(host, 16);
    return Number.isInteger(n) && n >= 0 && n <= 0xffffffff ? n >>> 0 : null;
  }
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    let val: number;
    if (/^0x[0-9a-f]+$/i.test(p)) {
      val = Number.parseInt(p, 16);
    } else if (/^0[0-7]+$/.test(p)) {
      val = Number.parseInt(p, 8);
    } else if (/^\d+$/.test(p)) {
      val = Number(p);
    } else {
      return null;
    }
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    out = ((out << 8) | val) >>> 0;
  }
  return out;
}

function isPrivateOrLoopbackIpv4(host: string): boolean {
  const ip = parseIpv4Int(host);
  if (ip === null) return false;
  const a = (ip >>> 24) & 0xff;
  const b = (ip >>> 16) & 0xff;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isPrivateOrLoopbackIpv6(host: string): boolean {
  if (
    host === "::1" ||
    host === "::" ||
    host === "0:0:0:0:0:0:0:1" ||
    host === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  if (host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
    return true;
  }
  const mappedPrefix = "::ffff:";
  if (host.startsWith(mappedPrefix)) {
    const rest = host.slice(mappedPrefix.length);
    if (isPrivateOrLoopbackIpv4(rest)) return true;
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(rest);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1]!, 16);
      const lo = Number.parseInt(hexMatch[2]!, 16);
      const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      if (isPrivateOrLoopbackIpv4(dotted)) return true;
    }
  }
  return false;
}

function normalizeHost(host: string): string {
  let normalized = host.replace(/^\[|\]$/g, "").toLowerCase();
  // DNS names may carry a trailing root dot (`localhost.`, `169.254.169.254.`).
  while (normalized.endsWith(".")) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function inspectUrlValue(
  rawUrl: string,
  allowRoot?: string
): { ruleId: string; reason: string } | null {
  const trimmed = rawUrl.trim();
  let candidate = trimmed;

  if (candidate.startsWith("//")) {
    // Protocol-relative URL (`//169.254.169.254/...`) must not be treated as a path.
    candidate = `http:${candidate}`;
  } else if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate)) {
    // Bare host / host:port (`169.254.169.254`, `localhost:8080`, `example.com/path`).
    if (/^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:\/.*)?$/.test(candidate)) {
      candidate = `http://${candidate}`;
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }

  if (parsed.protocol === "file:") {
    const decodedFilePath = decodeURIComponent(parsed.pathname);
    return (
      inspectPathValue(decodedFilePath, allowRoot) ?? {
        ruleId: "deny_path_traversal",
        reason: `Filesystem guardrail blocked file:// URI '${rawUrl}'.`,
      }
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) return null;
  if (
    METADATA_HOSTS.has(host) ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal") ||
    isPrivateOrLoopbackIpv4(host) ||
    isPrivateOrLoopbackIpv6(host)
  ) {
    return {
      ruleId: "deny_ssrf_metadata",
      reason: `Egress guardrail blocked SSRF/metadata target '${host}'.`,
    };
  }

  return null;
}

/**
 * Collect string leaves while retaining the enclosing property name and array index,
 * e.g. `{ paths: ["/etc/passwd"] }` -> `{ key: "paths[0]", value: "/etc/passwd" }`.
 * Nested objects reset the key hint to the immediate property name (matching the
 * historical behavior) so `{ args: { path: "..." } }` still classifies as `path`.
 */
function collectKeyedStrings(
  value: unknown,
  out: Array<{ key: string; value: string }> = [],
  keyHint = ""
): Array<{ key: string; value: string }> {
  if (typeof value === "string") {
    if (keyHint) out.push({ key: keyHint.toLowerCase(), value });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      collectKeyedStrings(item, out, keyHint ? `${keyHint}[${index}]` : `[${index}]`);
    });
    return out;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      collectKeyedStrings(child, out, key);
    }
  }
  return out;
}

function baseArgKey(key: string): string {
  return key.replace(/\[\d+\]/g, "");
}

function looksLikeHttpUrl(value: string): boolean {
  return /^(?:https?|file):\/\//i.test(value) || value.startsWith("//");
}

function extractEgressHost(value: string): string | undefined {
  let candidate = value.trim();
  if (candidate.startsWith("//")) candidate = `http:${candidate}`;
  else if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(candidate)) {
    if (!/^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d+)?(?:\/.*)?$/.test(candidate)) {
      return undefined;
    }
    candidate = `http://${candidate}`;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
    const host = normalizeHost(parsed.hostname);
    return host || undefined;
  } catch {
    return undefined;
  }
}

export interface InvocationTelemetry {
  sqlClassification: "none" | "readonly" | "write" | "destructive";
  sqlStatementCount: number;
  normalizedPaths: string[];
  egressHosts: string[];
  hadSensitiveArgNames: boolean;
}

/**
 * Inspect tool arguments for audit/learning metadata without capturing raw secret values.
 */
export function extractInvocationTelemetry(
  toolName: string,
  args: Record<string, unknown> | undefined
): InvocationTelemetry {
  void toolName;
  const entries = collectKeyedStrings(args ?? {});
  let sqlClassification: InvocationTelemetry["sqlClassification"] = "none";
  let sqlStatementCount = 0;
  const normalizedPaths: string[] = [];
  const egressHosts: string[] = [];
  let hadSensitiveArgNames = false;
  const classificationRank: Record<InvocationTelemetry["sqlClassification"], number> = {
    none: 0,
    readonly: 1,
    write: 2,
    destructive: 3,
  };

  for (const { key, value } of entries) {
    const baseKey = baseArgKey(key);

    if (SENSITIVE_ARG_KEY.test(baseKey)) {
      hadSensitiveArgNames = true;
      continue;
    }

    if (SQL_ARG_KEYS.has(baseKey)) {
      const analysis = analyzeSql(value);
      sqlStatementCount = Math.max(sqlStatementCount, analysis.statementCount);
      if (classificationRank[analysis.classification] > classificationRank[sqlClassification]) {
        sqlClassification = analysis.classification;
      }
    }

    if (PATH_ARG_KEYS.has(baseKey)) {
      normalizedPaths.push(decodeIterative(value).replace(/\\/g, "/"));
    }

    if (URL_ARG_KEYS.has(baseKey) || looksLikeHttpUrl(value)) {
      const host = extractEgressHost(value);
      if (host) egressHosts.push(host);
    }
  }

  return {
    sqlClassification,
    sqlStatementCount,
    normalizedPaths: Array.from(new Set(normalizedPaths)),
    egressHosts: Array.from(new Set(egressHosts)),
    hadSensitiveArgNames,
  };
}

/**
 * Evaluate an MCP `tools/call` invocation against Boltpin's default zero-DB
 * guardrail pack: `deny_destructive_ddl`, `deny_path_traversal`, `deny_ssrf_metadata`.
 */
export function evaluateDefaultGuardrails(
  toolName: string,
  args: Record<string, unknown> | undefined,
  options: GuardOptions = {}
): GuardVerdict {
  const start = performance.now();
  void toolName;
  const entries = collectKeyedStrings(args ?? {});

  for (const { key, value } of entries) {
    const baseKey = baseArgKey(key);

    if (SQL_ARG_KEYS.has(baseKey)) {
      const sqlHit = inspectSqlValue(value);
      if (sqlHit) {
        return {
          decision: "DENY",
          ...sqlHit,
          latencyMs: Number((performance.now() - start).toFixed(2)),
          source: "local-guardrails",
        };
      }
      // SQL text is not a filesystem path / URL; do not re-classify string literals.
      continue;
    }

    if (looksLikeHttpUrl(value)) {
      const urlHit = inspectUrlValue(value, options.allowRoot);
      if (urlHit) {
        return {
          decision: "DENY",
          ...urlHit,
          latencyMs: Number((performance.now() - start).toFixed(2)),
          source: "local-guardrails",
        };
      }
      continue;
    }

    if (PATH_ARG_KEYS.has(baseKey) || value.includes("../") || value.includes("..\\")) {
      const pathHit = inspectPathValue(value, options.allowRoot);
      if (pathHit) {
        return {
          decision: "DENY",
          ...pathHit,
          latencyMs: Number((performance.now() - start).toFixed(2)),
          source: "local-guardrails",
        };
      }
    }

    if (URL_ARG_KEYS.has(baseKey)) {
      const urlHit = inspectUrlValue(value, options.allowRoot);
      if (urlHit) {
        return {
          decision: "DENY",
          ...urlHit,
          latencyMs: Number((performance.now() - start).toFixed(2)),
          source: "local-guardrails",
        };
      }
    }
  }

  return {
    decision: "ALLOW",
    ruleId: "default_guardrails_pass",
    reason: "All default Boltpin MCP guardrails satisfied.",
    latencyMs: Number((performance.now() - start).toFixed(2)),
    source: "local-guardrails",
  };
}
