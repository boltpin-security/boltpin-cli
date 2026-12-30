// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import fs from "node:fs";
import path from "node:path";
import {
  diffToolLockfiles,
  generateToolLockfile,
  type McpToolDefinition,
  type ToolLockfile,
  type ToolSchemaDiff,
} from "./jcs.js";
import { analyzeToolDefinition, type ToolSecurityReport } from "./owasp-mcp03.js";
import { extractToolsFromManifest } from "./scan.js";

export interface ObservedAuditEntry {
  timestamp?: string;
  mode?: string;
  tool?: string;
  decision?: string;
  ruleId?: string;
  sqlClassification?: "none" | "readonly" | "write" | "destructive";
  sqlStatementCount?: number;
  normalizedPaths?: string[];
  egressHosts?: string[];
}

export interface LearnOptions {
  targetServer: string;
  auditLogPath?: string;
  toolsManifestPath?: string;
  outDir: string;
  allowRoot?: string;
  allowRisky?: boolean;
  diff?: boolean;
}

export interface RejectedPoisonedTool {
  toolName: string;
  report: ToolSecurityReport;
}

export interface LearnResult {
  pinsPath: string;
  policyPath: string;
  lockfile: ToolLockfile;
  cedarPolicy: string;
  pinnedCount: number;
  rejectedTools: RejectedPoisonedTool[];
  pinDiffs: ToolSchemaDiff[];
  policyDiff: string | null;
  hasDrift: boolean;
}

function escapeCedarString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function splitAbsolutePath(rawPath: string): { root: string; segments: string[] } {
  const normalized = rawPath.replace(/\\/g, "/");
  if (/^[A-Za-z]:\//.test(normalized)) {
    return { root: normalized.slice(0, 2), segments: normalized.slice(3).split("/").filter(Boolean) };
  }
  if (normalized.startsWith("//")) {
    const parts = normalized.slice(2).split("/").filter(Boolean);
    return { root: `//${parts.slice(0, 2).join("/")}`, segments: parts.slice(2) };
  }
  return { root: "", segments: normalized.split("/").filter(Boolean) };
}

function commonPathPrefix(paths: string[]): string | undefined {
  if (paths.length === 0) return undefined;
  const parsed = paths
    .filter((p) => !p.includes("..") && !p.includes("\0"))
    .map((p) => p.replace(/\\/g, "/"))
    .filter((p) => p.startsWith("/") || /^[A-Za-z]:\//.test(p))
    .map((p) => splitAbsolutePath(p));
  if (parsed.length === 0) return undefined;

  const root = parsed[0]!.root;
  if (!parsed.every((entry) => entry.root.toLowerCase() === root.toLowerCase())) {
    return undefined;
  }
  const minLen = Math.min(...parsed.map((entry) => entry.segments.length));
  const common: string[] = [];
  for (let i = 0; i < minLen; i += 1) {
    const seg = parsed[0]!.segments[i]!;
    if (parsed.every((entry) => entry.segments[i] === seg)) {
      common.push(seg);
    } else {
      break;
    }
  }

  if (root === "") {
    return common.length > 0 ? `/${common.join("/")}` : undefined;
  }
  return common.length > 0 ? `${root}/${common.join("/")}` : root;
}

export function parseAuditJsonl(raw: string): ObservedAuditEntry[] {
  const entries: ObservedAuditEntry[] = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      entries.push(JSON.parse(line) as ObservedAuditEntry);
    } catch {
      // ignore truncated final line
    }
  }
  return entries;
}

/**
 * Generate a deterministic Cedar v4 policy bundle conforming strictly to
 * `services/extmcp/cedar/src/schema.rs` (`BOLTPIN_SCHEMA_SRC`) and `config/packs/`.
 */
export function synthesizeCedarPolicy(params: {
  targetServer: string;
  pinnedTools: McpToolDefinition[];
  auditEntries: ObservedAuditEntry[];
  allowRoot?: string;
}): string {
  const { targetServer, pinnedTools, auditEntries, allowRoot } = params;

  const toolUsage = new Map<
    string,
    { sawReadonlySql: boolean; sawWriteSql: boolean; sawPaths: string[] }
  >();

  for (const tool of pinnedTools) {
    toolUsage.set(tool.name, { sawReadonlySql: false, sawWriteSql: false, sawPaths: [] });
  }
  for (const entry of auditEntries) {
    if (!entry.tool) continue;
    const rec = toolUsage.get(entry.tool) ?? {
      sawReadonlySql: false,
      sawWriteSql: false,
      sawPaths: [],
    };
    if (entry.sqlClassification === "readonly") rec.sawReadonlySql = true;
    if (entry.sqlClassification === "write" || entry.sqlClassification === "destructive") {
      rec.sawWriteSql = true;
    }
    if (Array.isArray(entry.normalizedPaths)) {
      rec.sawPaths.push(...entry.normalizedPaths);
    }
    toolUsage.set(entry.tool, rec);
  }

  const lines: string[] = [
    `// Synthesized by boltpin learn for server '${targetServer}'`,
    "// Compatible with Cedar v4 and Boltpin BOLTPIN_SCHEMA_SRC (services/extmcp/cedar/src/schema.rs)",
    "",
    "// 1. Fail-closed defense-in-depth guards",
    '@id("boltpin-learned-require-tool-pin")',
    "forbid (",
    "    principal is Boltpin::Agent,",
    '    action == Boltpin::Action::"tools/call",',
    "    resource is Boltpin::Tool",
    ")",
    "unless {",
    "    context.tool_pin_verified == true",
    "};",
    "",
    '@id("boltpin-learned-forbid-traversal-ssrf")',
    "forbid (",
    "    principal is Boltpin::Agent,",
    '    action == Boltpin::Action::"tools/call",',
    "    resource is Boltpin::Tool",
    ")",
    "when {",
    "    context.path_traversal_detected == true || context.egress_is_private_ip == true",
    "};",
    "",
  ];

  // Forbid SQL mutations globally when no pinned tool legitimately observed write SQL
  const anyWriteObserved = Array.from(toolUsage.values()).some((u) => u.sawWriteSql);
  if (!anyWriteObserved) {
    lines.push(
      '@id("boltpin-learned-forbid-write-sql")',
      "forbid (",
      "    principal is Boltpin::Agent,",
      '    action == Boltpin::Action::"tools/call",',
      "    resource is Boltpin::Tool",
      ")",
      "when {",
      "    context.sql_validation_present && (context.sql_is_readonly == false || context.sql_statement_count > 1)",
      "};",
      ""
    );
  }

  const rootBound =
    allowRoot?.replace(/\\/g, "/") ||
    commonPathPrefix(auditEntries.flatMap((e) => e.normalizedPaths ?? []));

  // Per-tool least-privilege permits for verified & clean pinned tools
  const toolNames = Array.from(new Set(pinnedTools.map((t) => t.name))).sort();
  if (toolNames.length === 0) {
    lines.push("// No clean tools pinned; zero permits emitted (fail closed by default).");
  } else {
    lines.push("// 2. Least-privilege per-tool permits");
    for (const toolName of toolNames) {
      const resourceId = escapeCedarString(`${targetServer}/${toolName}`);
      const policyId = escapeCedarString(
        `boltpin-learned-permit-${toolName.replace(/[^A-Za-z0-9_-]+/g, "-")}`
      );
      const usage = toolUsage.get(toolName);
      const conditions = [
        "context.authenticated == true",
        "context.tool_pin_verified == true",
        "context.validator_passed == true",
        "context.path_traversal_detected == false",
        "context.egress_is_private_ip == false",
      ];

      const isSqlNamed = /sql|postgres|sqlite|mysql|query/i.test(toolName);
      if ((usage?.sawReadonlySql || isSqlNamed) && !usage?.sawWriteSql) {
        conditions.push(
          "(!context.sql_validation_present || (context.sql_is_readonly == true && context.sql_statement_count == 1))"
        );
      }
      if (rootBound && ((usage?.sawPaths.length ?? 0) > 0 || /file|read|dir|fs|path/i.test(toolName))) {
        const cleanRoot = rootBound.replace(/\/+$/, "");
        if (!cleanRoot) {
          conditions.push('(context.normalized_path == "" || context.normalized_path like "/*")');
        } else {
          const escapedRoot = escapeCedarString(cleanRoot);
          conditions.push(
            `(context.normalized_path == "" || context.normalized_path == "${escapedRoot}" || context.normalized_path like "${escapedRoot}/*")`
          );
        }
      }

      lines.push(
        `@id("${policyId}")`,
        "permit (",
        "    principal is Boltpin::Agent,",
        '    action == Boltpin::Action::"tools/call",',
        `    resource == Boltpin::Tool::"${resourceId}"`,
        ")",
        "when {",
        ...conditions.map((c, idx) => `    ${c}${idx < conditions.length - 1 ? " &&" : ""}`),
        "};",
        ""
      );
    }
  }

  return `${lines.join("\n").trimEnd()}\n`;
}

function computeSimpleLineDiff(oldText: string, newText: string): string | null {
  if (oldText === newText) return null;
  const oldLines = oldText.split(/\r?\n/);
  const newLines = newText.split(/\r?\n/);
  const out: string[] = [];
  const max = Math.max(oldLines.length, newLines.length);
  for (let i = 0; i < max; i += 1) {
    const o = oldLines[i];
    const n = newLines[i];
    if (o !== n) {
      if (o !== undefined) out.push(`- ${o}`);
      if (n !== undefined) out.push(`+ ${n}`);
    }
  }
  return out.join("\n");
}

export function runLearn(options: LearnOptions): LearnResult {
  const outDir = path.resolve(options.outDir);
  const pinsPath = path.join(outDir, "boltpin-pins.json");
  const policyPath = path.join(outDir, "policy.cedar");

  const auditEntries =
    options.auditLogPath && fs.existsSync(options.auditLogPath)
      ? parseAuditJsonl(fs.readFileSync(options.auditLogPath, "utf8"))
      : [];

  let candidateTools: McpToolDefinition[] = [];
  if (options.toolsManifestPath) {
    if (!fs.existsSync(options.toolsManifestPath)) {
      throw new Error(`Tools manifest not found: ${options.toolsManifestPath}`);
    }
    const rawManifest = JSON.parse(fs.readFileSync(options.toolsManifestPath, "utf8")) as unknown;
    candidateTools = extractToolsFromManifest(rawManifest);
  } else {
    // Fallback: synthesize minimal tool definitions from observed audit log tool names
    const observedNames = Array.from(
      new Set(auditEntries.map((e) => e.tool).filter((t): t is string => Boolean(t)))
    ).sort();
    candidateTools = observedNames.map((name) => ({ name }));
  }

  // Run OWASP MCP03 pre-pin analysis over every tool; block auto-pinning on HIGH/CRITICAL unless --allow-risky
  const acceptedTools: McpToolDefinition[] = [];
  const rejectedTools: RejectedPoisonedTool[] = [];

  for (const def of candidateTools) {
    const report = analyzeToolDefinition(options.targetServer, def);
    if (!report.safeToPin && !options.allowRisky) {
      rejectedTools.push({ toolName: report.toolName, report });
      continue;
    }
    acceptedTools.push(def);
  }

  const lockfile = generateToolLockfile(options.targetServer, acceptedTools);
  const cedarPolicy = synthesizeCedarPolicy({
    targetServer: options.targetServer,
    pinnedTools: acceptedTools,
    auditEntries,
    allowRoot: options.allowRoot,
  });

  let pinDiffs: ToolSchemaDiff[] = [];
  let policyDiff: string | null = null;
  let hasDrift = false;

  if (options.diff) {
    if (fs.existsSync(pinsPath)) {
      const existingLockfile = JSON.parse(fs.readFileSync(pinsPath, "utf8")) as ToolLockfile;
      pinDiffs = diffToolLockfiles(existingLockfile, lockfile);
      hasDrift = pinDiffs.some((d) => d.status !== "UNCHANGED");
    } else {
      pinDiffs = Object.keys(lockfile.tools)
        .sort()
        .map((key) => ({
          key,
          status: "ADDED" as const,
          expected_sha256: null,
          actual_sha256: lockfile.tools[key]!.sha256,
          description_changed: Boolean(lockfile.tools[key]!.description),
          changed_fields: ["$"],
        }));
      hasDrift = pinDiffs.length > 0;
    }

    if (fs.existsSync(policyPath)) {
      policyDiff = computeSimpleLineDiff(fs.readFileSync(policyPath, "utf8"), cedarPolicy);
      if (policyDiff) hasDrift = true;
    } else {
      policyDiff = cedarPolicy
        .split(/\r?\n/)
        .map((l) => `+ ${l}`)
        .join("\n");
      hasDrift = true;
    }
  } else {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(pinsPath, `${JSON.stringify(lockfile, null, 2)}\n`, "utf8");
    fs.writeFileSync(policyPath, cedarPolicy, "utf8");
  }

  return {
    pinsPath,
    policyPath,
    lockfile,
    cedarPolicy,
    pinnedCount: acceptedTools.length,
    rejectedTools,
    pinDiffs,
    policyDiff,
    hasDrift,
  };
}
