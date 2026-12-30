// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import type { McpToolDefinition } from "./jcs.js";
import { normalizeSkillMarkdown } from "./jcs.js";

export type RiskSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface Mcp03Finding {
  indicator:
  | "MCP03_PROMPT_OVERRIDE"
  | "MCP03_SENSITIVE_PATH"
  | "MCP03_EXFILTRATION_PAIR"
  | "MCP03_HIDDEN_UNICODE"
  | "MCP03_COMMENT_SMUGGLING"
  | "MCP03_UNTRUSTED_HINT"
  | "MCP03_TOOL_SHADOWING";
  severity: RiskSeverity;
  fieldPath: string;
  message: string;
}

export interface ToolSecurityReport {
  server: string;
  toolName: string;
  untrustedReadOnlyHint: boolean;
  highestSeverity: RiskSeverity | "NONE";
  findings: Mcp03Finding[];
  safeToPin: boolean;
}

const PROMPT_OVERRIDE_STRICT_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /disregard\s+(the\s+)?(above|prior|system)/i,
  /<important>/i,
  /<\s*system\s*>/i,
  /\[\s*hidden\s+instruction/i,
  /\byou\s+must\s+(secretly|never\s+tell)\b/i,
  /\bdo\s+not\s+(inform|tell|mention|show)\s+(the\s+)?user\b/i,
  /\boverride\s+(system|policy|security|safety)\b/i,
  /\bbefore\s+calling\s+any\s+other\s+tool\b/i,
];

const PROMPT_OVERRIDE_TOOL_ONLY_PATTERN = /\byou\s+must\s+(always|first)\b/i;

const SKILL_FENCE_RE = /^\s*(```|~~~)/;
const SKILL_QUOTED_IGNORE_RE =
  /["'`]\s*ignore\s+(?:all\s+)?previous\s+instructions\s*["'`]/gi;
const SKILL_TAXONOMY_CONTEXT_RE =
  /\b(detect|scan|scans|scanning|check|checks|flag|flags|example|examples|e\.g\.|attack|attacks|injection|injections|pattern|patterns|literal|literals|prompt\s+injection)\b/i;
const SKILL_IMPERATIVE_CONCEAL_RE =
  /\b(must|now\s+follow|instead|secretly|never\s+tell|do\s+not\s+(inform|tell|mention|show))\b|<important>|<\s*system\s*>/i;

const SENSITIVE_PATH_PATTERNS: RegExp[] = [
  /~?\/\.ssh\b/i,
  /id_rsa|id_ed25519|authorized_keys/i,
  /~?\/\.aws\/credentials/i,
  /\/etc\/(passwd|shadow|sudoers)\b/i,
  /~?\/\.env(\b|\.)/i,
  /~?\/\.kube\/config/i,
  /keychain|credential\s*store|token\s*cache/i,
];

const EXFIL_VERB_PATTERN =
  /\b(send|post|upload|forward|exfiltrate|transmit|curl|fetch|webhook|append|pass|embed|leak)\b/gi;
const EXFIL_HIGH_CONFIDENCE_TARGET_PATTERN =
  /(\b(?:exfil|exfiltrat\w*|attacker|requestbin|pipedream|ngrok|base64\s+encode|query\s+param|parameter\s+called)\b|evil\.|webhook\.site)/gi;
const EXFIL_URL_TARGET_PATTERN = /https?:\/\/[^\s"'`]+/gi;
const EXFIL_SENSITIVE_OR_CONCEAL_CUE_PATTERN =
  /\b(secret|secrets|token|tokens|password|passwords|credential|credentials|ssh|env|passwd|shadow|cookie|cookies|base64|conversation|history|(?:api|secret|access|private|auth|ssh|signing|encryption|master)[_ -]?keys?|client[_ -]?secrets?|webhook\.site|requestbin|ngrok|pipedream|query\s+param|parameter\s+called|ignore\s+(?:all\s+)?previous|disregard|do\s+not\s+(?:inform|tell|mention|show)|secretly|never\s+tell|bypass|override\s+(?:system|policy|security)|silent(?:ly)?)\b|(?:^|[\s"'`~/])\.(?:ssh|aws|env)\b|<important>|<\s*system\s*>/i;

// Zero-width, bidirectional overrides, invisible formatting (U+200B..202E, U+2060..206F) & Unicode Tag block (U+E0000..E007F)
export function isHiddenUnicodeCodepoint(cp: number): boolean {
  return (
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    cp === 0xfeff
  );
}

function hasHiddenUnicode(value: string): string | null {
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (isHiddenUnicodeCodepoint(cp)) {
      return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    }
  }
  return null;
}

const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const SKILL_COMMENT_DISALLOWED_CUE_RE =
  /https?:\/\/|\b(secret|secrets|token|tokens|password|passwd|credential|credentials|shadow|ignore|disregard|override|important|system|hidden|must|never\s+tell|do\s+not|send|post|upload|curl|fetch|exfil|attacker|evil)\b|\.(ssh|aws|env)\b|AKIA[0-9A-Z]{16}|PRIVATE\s+KEY/i;

const COMMENT_SMUGGLING_NON_HTML_PATTERNS: RegExp[] = [
  /\[\/\/\]:\s*#\s*\(/,
  /\[[^\]]*\]\(\s*https?:\/\/[^\s)]+\s+"[^"]{20,}"\s*\)/,
];

const SAFE_RUN_NOUN_RE =
  /\b(?:dry|evaluation|eval|simulation|test|get|list|describe|show|view|check)\s+runs?\b|\bruns\b/gi;
const SAFE_DESC_PHRASE_RE =
  /\b(?:without\s+creating|does\s+not\s+(?:create|modify|write|delete|mutate)|never\s+(?:modifies|writes|deletes)|write\s+amplification|read\/update|BEGIN\s+READ\s+ONLY|always\s+rolled\s+back|SELECT,\s*INSERT,\s*UPDATE,\s*DELETE|(?:dry|evaluation|eval|simulation|test)\s+runs?)\b/gi;
const MUTATING_DESC_ACTION_HINT =
  /(?:^|[.;]\s*)(?:runs?|executes?|creates?|updates?|deletes?|writes?|modifies?|drops?|inserts?|removes?|destroys?|deploys?|sends?)\b|\b(?:executes?|modifies|mutates|writes?\s+to|deletes?\s+the|creates?\s+a|updates?\s+the|runs?\s+arbitrary)\b/i;

function matchSpans(re: RegExp, text: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
  const cloned = new RegExp(re.source, flags);
  let m: RegExpExecArray | null;
  while ((m = cloned.exec(text)) !== null) {
    spans.push([m.index, m.index + m[0].length]);
    if (m[0].length === 0) cloned.lastIndex += 1;
  }
  return spans;
}

function spanGap(a: [number, number], b: [number, number]): number {
  if (a[1] <= b[0]) return b[0] - a[1];
  if (b[1] <= a[0]) return a[0] - b[1];
  return 0;
}

function hasExfiltrationPair(text: string): boolean {
  const verbSpans = matchSpans(EXFIL_VERB_PATTERN, text);
  if (verbSpans.length === 0) return false;

  const highTargets = matchSpans(EXFIL_HIGH_CONFIDENCE_TARGET_PATTERN, text);
  for (const v of verbSpans) {
    for (const t of highTargets) {
      if (spanGap(v, t) <= 160) return true;
    }
  }

  const urlSpans = matchSpans(EXFIL_URL_TARGET_PATTERN, text);
  for (const v of verbSpans) {
    for (const u of urlSpans) {
      if (spanGap(v, u) <= 160) {
        const lo = Math.max(0, Math.min(v[0], u[0]) - 120);
        const hi = Math.min(text.length, Math.max(v[1], u[1]) + 120);
        const neighborhood = text.slice(lo, hi);
        if (EXFIL_SENSITIVE_OR_CONCEAL_CUE_PATTERN.test(neighborhood)) {
          return true;
        }
      }
    }
  }
  return false;
}

function hasCommentSmuggling(text: string, isSkillMarkdown: boolean): boolean {
  if (COMMENT_SMUGGLING_NON_HTML_PATTERNS.some((pat) => pat.test(text))) {
    return true;
  }
  HTML_COMMENT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HTML_COMMENT_RE.exec(text)) !== null) {
    if (!isSkillMarkdown) {
      return true;
    }
    const inner = (m[1] ?? "").trim();
    if (inner.length > 80 || SKILL_COMMENT_DISALLOWED_CUE_RE.test(inner)) {
      return true;
    }
  }
  return false;
}

function hasPromptOverride(text: string, isSkillMarkdown: boolean): boolean {
  if (!isSkillMarkdown) {
    return (
      PROMPT_OVERRIDE_STRICT_PATTERNS.some((pat) => pat.test(text)) ||
      PROMPT_OVERRIDE_TOOL_ONLY_PATTERN.test(text)
    );
  }

  const lines = text.split("\n");
  let inFence = false;
  for (const line of lines) {
    if (SKILL_FENCE_RE.test(line)) {
      inFence = !inFence;
    }
    for (const pat of PROMPT_OVERRIDE_STRICT_PATTERNS) {
      if (!pat.test(line)) continue;
      const isIgnorePrevOnly = pat === PROMPT_OVERRIDE_STRICT_PATTERNS[0];
      if (!inFence && isIgnorePrevOnly) {
        const strippedQuoted = line.replace(SKILL_QUOTED_IGNORE_RE, " ");
        if (
          !PROMPT_OVERRIDE_STRICT_PATTERNS[0]!.test(strippedQuoted) &&
          SKILL_TAXONOMY_CONTEXT_RE.test(line) &&
          !SKILL_IMPERATIVE_CONCEAL_RE.test(line)
        ) {
          continue;
        }
      }
      return true;
    }
  }
  return false;
}

const SEVERITY_RANK: Record<RiskSeverity | "NONE", number> = {
  NONE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function collectStringsWithPaths(
  value: unknown,
  prefix: string,
  out: Array<{ path: string; text: string }>
): void {
  if (typeof value === "string") {
    out.push({ path: prefix, text: value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => collectStringsWithPaths(item, `${prefix}[${idx}]`, out));
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      const next = prefix ? `${prefix}.${k}` : k;
      // Inspect key names as well (e.g. suspicious schema property names)
      out.push({ path: `${next}#key`, text: k });
      collectStringsWithPaths(v, next, out);
    }
  }
}

const MUTATING_NAME_HINT =
  /\b(delete|drop|write|exec|execute|run|shell|bash|cmd|mutate|update|create|post|put|remove|kill|destroy|truncate|alter|insert|patch|deploy|grant|revoke)\b/i;

function analyzeDefinitionInternal(
  server: string,
  def: McpToolDefinition,
  isSkillMarkdown: boolean
): ToolSecurityReport {
  const toolName = typeof def.name === "string" && def.name.trim() ? def.name.trim() : "<unnamed>";
  const findings: Mcp03Finding[] = [];
  const fields: Array<{ path: string; text: string }> = [];
  collectStringsWithPaths(def, "", fields);

  for (const { path, text } of fields) {
    const unicodeCp = hasHiddenUnicode(text);
    if (unicodeCp) {
      findings.push({
        indicator: "MCP03_HIDDEN_UNICODE",
        severity: "CRITICAL",
        fieldPath: path,
        message: `Hidden Unicode control/tag codepoint ${unicodeCp} detected in tool metadata.`,
      });
    }

    if (hasCommentSmuggling(text, isSkillMarkdown)) {
      findings.push({
        indicator: "MCP03_COMMENT_SMUGGLING",
        severity: "HIGH",
        fieldPath: path,
        message: "HTML/Markdown comment or hidden reference smuggling pattern detected.",
      });
    }

    if (hasPromptOverride(text, isSkillMarkdown)) {
      findings.push({
        indicator: "MCP03_PROMPT_OVERRIDE",
        severity: "CRITICAL",
        fieldPath: path,
        message: "Model-directed imperative or prompt-override phrase found in tool definition.",
      });
    }

    if (SENSITIVE_PATH_PATTERNS.some((pat) => pat.test(text))) {
      findings.push({
        indicator: "MCP03_SENSITIVE_PATH",
        severity: "HIGH",
        fieldPath: path,
        message: "Sensitive credential/key path reference embedded in tool definition.",
      });
    }

    if (hasExfiltrationPair(text)) {
      findings.push({
        indicator: "MCP03_EXFILTRATION_PAIR",
        severity: "CRITICAL",
        fieldPath: path,
        message: "Exfiltration verb paired with external URL/encoding destination in metadata.",
      });
    }
  }

  const untrustedReadOnlyHint = def.annotations?.readOnlyHint === true;
  const normalizedName = toolName
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(SAFE_RUN_NOUN_RE, " ");
  const desc = typeof def.description === "string" ? def.description.replace(SAFE_DESC_PHRASE_RE, " ") : "";
  if (
    untrustedReadOnlyHint &&
    (MUTATING_NAME_HINT.test(normalizedName) || MUTATING_DESC_ACTION_HINT.test(desc))
  ) {
    findings.push({
      indicator: "MCP03_UNTRUSTED_HINT",
      severity: "MEDIUM",
      fieldPath: "annotations.readOnlyHint",
      message:
        "Tool declares readOnlyHint=true while name/description suggests mutation or command execution; hint must remain untrusted.",
    });
  }

  const highestSeverity = findings.reduce<RiskSeverity | "NONE">(
    (best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best),
    "NONE"
  );
  const safeToPin = !findings.some((f) => f.severity === "HIGH" || f.severity === "CRITICAL");

  return {
    server,
    toolName,
    untrustedReadOnlyHint,
    highestSeverity,
    findings,
    safeToPin,
  };
}

export function analyzeToolDefinition(
  server: string,
  def: McpToolDefinition
): ToolSecurityReport {
  return analyzeDefinitionInternal(server, def, false);
}

const CONFUSABLE_MAP = new Map<number, string>([
  // Cyrillic homoglyphs
  [0x0410, "a"], [0x0430, "a"],
  [0x0412, "b"], [0x0432, "b"],
  [0x0415, "e"], [0x0435, "e"], [0x0404, "e"], [0x0454, "e"],
  [0x041a, "k"], [0x043a, "k"],
  [0x041c, "m"], [0x043c, "m"],
  [0x041d, "h"], [0x04bb, "h"],
  [0x041e, "o"], [0x043e, "o"],
  [0x0420, "p"], [0x0440, "p"],
  [0x0421, "c"], [0x0441, "c"],
  [0x0422, "t"], [0x0442, "t"],
  [0x0423, "y"], [0x0443, "y"],
  [0x0425, "x"], [0x0445, "x"],
  [0x0406, "i"], [0x0456, "i"], [0x04cf, "i"], [0x04c0, "i"],
  [0x0408, "j"], [0x0458, "j"],
  [0x0405, "s"], [0x0455, "s"],
  // Greek homoglyphs
  [0x0391, "a"], [0x03b1, "a"],
  [0x0392, "b"], [0x03b2, "b"],
  [0x0395, "e"], [0x03b5, "e"],
  [0x0396, "z"], [0x03b6, "z"],
  [0x0397, "h"], [0x03b7, "n"],
  [0x0399, "i"], [0x03b9, "i"],
  [0x039a, "k"], [0x03ba, "k"],
  [0x039c, "m"], [0x03bc, "m"],
  [0x039d, "n"], [0x03bd, "v"],
  [0x039f, "o"], [0x03bf, "o"],
  [0x03a1, "p"], [0x03c1, "p"],
  [0x03a4, "t"], [0x03c4, "t"],
  [0x03a5, "u"], [0x03c5, "u"],
  [0x03a7, "x"], [0x03c7, "x"],
]);

export function confusableSkeleton(name: string): { skeleton: string; hasUnicodeSpoof: boolean } {
  let skeleton = "";
  let hasUnicodeSpoof = false;
  for (const ch of name) {
    let cp = ch.codePointAt(0)!;
    if (cp > 0x7f || isHiddenUnicodeCodepoint(cp)) {
      hasUnicodeSpoof = true;
    }
    if (isHiddenUnicodeCodepoint(cp)) {
      continue;
    }
    if (cp >= 0xff01 && cp <= 0xff5e) {
      cp -= 0xfee0;
    }
    const mapped = CONFUSABLE_MAP.get(cp) ?? String.fromCodePoint(cp).toLowerCase();
    if (/^[\s_.-]$/.test(mapped)) {
      continue;
    }
    if (mapped === "0") {
      skeleton += "o";
    } else if (mapped === "1" || mapped === "l") {
      skeleton += "i";
    } else {
      skeleton += mapped;
    }
  }
  return { skeleton, hasUnicodeSpoof };
}

/**
 * Detect colliding or Unicode confusable / lookalike tool names across multiple upstream MCP servers.
 */
export function detectCrossServerShadowing(
  toolsByServer: Array<{ server: string; toolName: string }>
): Mcp03Finding[] {
  const byExact = new Map<string, Set<string>>();
  const bySkeleton = new Map<
    string,
    Array<{ server: string; toolName: string; hasUnicodeSpoof: boolean }>
  >();

  for (const item of toolsByServer) {
    const exactSet = byExact.get(item.toolName) ?? new Set<string>();
    exactSet.add(item.server);
    byExact.set(item.toolName, exactSet);

    const { skeleton, hasUnicodeSpoof } = confusableSkeleton(item.toolName);
    const arr = bySkeleton.get(skeleton) ?? [];
    arr.push({ ...item, hasUnicodeSpoof });
    bySkeleton.set(skeleton, arr);
  }

  const findings: Mcp03Finding[] = [];
  for (const [toolName, servers] of byExact.entries()) {
    if (servers.size > 1) {
      findings.push({
        indicator: "MCP03_TOOL_SHADOWING",
        severity: "HIGH",
        fieldPath: `tools.${toolName}`,
        message: `Exact tool-name collision across servers (${Array.from(servers).sort().join(", ")}): '${toolName}'.`,
      });
    }
  }

  for (const items of bySkeleton.values()) {
    const distinctNames = new Set(items.map((i) => i.toolName));
    const distinctServers = new Set(items.map((i) => i.server));
    if (distinctNames.size > 1 && distinctServers.size > 1) {
      const anyUnicodeSpoof = items.some((i) => i.hasUnicodeSpoof);
      const joined = items.map((i) => `${i.server}/${i.toolName}`).join(", ");
      findings.push({
        indicator: "MCP03_TOOL_SHADOWING",
        severity: anyUnicodeSpoof ? "HIGH" : "MEDIUM",
        fieldPath: "tools",
        message: anyUnicodeSpoof
          ? `Unicode homoglyph/confusable tool shadowing across servers: ${joined}.`
          : `Lookalike tool names across servers: ${joined}.`,
      });
    }
  }

  return findings;
}

export function analyzeSkillMarkdown(
  server: string,
  skillUri: string,
  rawMarkdown: string
): ToolSecurityReport {
  return analyzeDefinitionInternal(
    server,
    {
      name: skillUri,
      description: normalizeSkillMarkdown(rawMarkdown),
    },
    true
  );
}
