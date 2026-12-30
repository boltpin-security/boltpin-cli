// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import crypto from "node:crypto";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ToolLockEntry {
  target_server: string;
  tool_name: string;
  sha256: string;
  description: string | null;
  definition: Record<string, unknown>;
}

export interface SkillLockEntry {
  target_server: string;
  skill_uri: string;
  sha256: string;
  byte_len: number;
}

export interface ToolLockfile {
  version: string;
  generated_at_rfc3339: string;
  tools: Record<string, ToolLockEntry>;
  skills?: Record<string, SkillLockEntry>;
}

export interface ToolSchemaDiff {
  key: string;
  status: "UNCHANGED" | "MODIFIED" | "ADDED" | "REMOVED";
  expected_sha256: string | null;
  actual_sha256: string | null;
  description_changed: boolean;
  changed_fields: string[];
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Serialize any JSON-compatible value into canonical RFC 8785 (JCS) form.
 * Matches Rust `serde_jcs::to_vec` output byte-for-byte.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number in RFC 8785 JCS");
    }
    // ES2015+ Number.prototype.toString / JSON.stringify produces shortest round-trip IEEE 754 representation,
    // and Object.is(-0) serializes to "0" per RFC 8785 §3.2.2.3.
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : canonicalizeJcs(item)
    );
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => {
        const v = obj[k];
        return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
      })
      .sort(compareUtf16CodeUnits);

    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw new Error(`Unsupported value type '${typeof value}' for RFC 8785 canonicalization`);
}

/**
 * Compute lowercase hex SHA-256 digest of RFC 8785 canonicalized JSON.
 */
export function digestToolDefinition(definition: unknown): string {
  const canonical = canonicalizeJcs(definition);
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function normalizeSkillMarkdown(rawMarkdown: string): string {
  return rawMarkdown.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function digestSkillMarkdown(rawMarkdown: string): string {
  const normalized = normalizeSkillMarkdown(rawMarkdown);
  return crypto.createHash("sha256").update(normalized, "utf8").digest("hex");
}

export function generateToolLockfile(
  targetServer: string,
  definitions: McpToolDefinition[],
  generatedAtRfc3339: string = new Date().toISOString()
): ToolLockfile {
  const rawEntries: Array<[string, ToolLockEntry]> = [];
  for (const def of definitions) {
    const name = typeof def?.name === "string" ? def.name.trim() : "";
    if (!name) {
      throw new Error("Tool definition is missing non-empty string 'name'");
    }
    const key = `${targetServer}/${name}`;
    const sha256 = digestToolDefinition(def);
    rawEntries.push([
      key,
      {
        target_server: targetServer,
        tool_name: name,
        sha256,
        description: typeof def.description === "string" ? def.description : null,
        definition: def as Record<string, unknown>,
      },
    ]);
  }

  rawEntries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const tools: Record<string, ToolLockEntry> = {};
  for (const [key, entry] of rawEntries) {
    tools[key] = entry;
  }

  return {
    version: "1.0.0",
    generated_at_rfc3339: generatedAtRfc3339,
    tools,
  };
}

function collectJsonDiff(prefix: string, left: unknown, right: unknown, out: string[]): void {
  if (canonicalizeJcs(left) === canonicalizeJcs(right)) {
    return;
  }
  if (
    left &&
    right &&
    typeof left === "object" &&
    typeof right === "object" &&
    !Array.isArray(left) &&
    !Array.isArray(right)
  ) {
    const lMap = left as Record<string, unknown>;
    const rMap = right as Record<string, unknown>;
    for (const k of Object.keys(lMap).sort()) {
      const p = prefix ? `${prefix}.${k}` : k;
      if (Object.prototype.hasOwnProperty.call(rMap, k)) {
        collectJsonDiff(p, lMap[k], rMap[k], out);
      } else {
        out.push(`- ${p}`);
      }
    }
    for (const k of Object.keys(rMap).sort()) {
      if (!Object.prototype.hasOwnProperty.call(lMap, k)) {
        const p = prefix ? `${prefix}.${k}` : k;
        out.push(`+ ${p}`);
      }
    }
    return;
  }
  out.push(`~ ${prefix || "$"}`);
}

export function diffToolDefinition(
  key: string,
  pinned: ToolLockEntry | undefined,
  incoming: McpToolDefinition | undefined
): ToolSchemaDiff {
  if (pinned && incoming) {
    const actual = digestToolDefinition(incoming);
    if (actual === pinned.sha256) {
      return {
        key,
        status: "UNCHANGED",
        expected_sha256: pinned.sha256,
        actual_sha256: actual,
        description_changed: false,
        changed_fields: [],
      };
    }
    const changed_fields: string[] = [];
    collectJsonDiff("", pinned.definition, incoming, changed_fields);
    const oldDesc = pinned.description ?? "";
    const newDesc = typeof incoming.description === "string" ? incoming.description : "";
    return {
      key,
      status: "MODIFIED",
      expected_sha256: pinned.sha256,
      actual_sha256: actual,
      description_changed: oldDesc !== newDesc,
      changed_fields,
    };
  }
  if (!pinned && incoming) {
    return {
      key,
      status: "ADDED",
      expected_sha256: null,
      actual_sha256: digestToolDefinition(incoming),
      description_changed: Boolean(incoming.description),
      changed_fields: ["$"],
    };
  }
  if (pinned && !incoming) {
    return {
      key,
      status: "REMOVED",
      expected_sha256: pinned.sha256,
      actual_sha256: null,
      description_changed: false,
      changed_fields: ["$"],
    };
  }
  throw new Error(`Cannot diff missing pinned and incoming definition for '${key}'`);
}

export function diffToolLockfiles(
  existing: ToolLockfile,
  candidate: ToolLockfile
): ToolSchemaDiff[] {
  const keys = Array.from(
    new Set([...Object.keys(existing.tools), ...Object.keys(candidate.tools)])
  ).sort();
  return keys.map((key) =>
    diffToolDefinition(
      key,
      existing.tools[key],
      candidate.tools[key]?.definition as McpToolDefinition | undefined
    )
  );
}
