// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import { isHiddenUnicodeCodepoint } from "./owasp-mcp03.js";

export type ResponseActionMode = "block" | "redact" | "annotate";

export const DEFAULT_MAX_RESPONSE_SCAN_BYTES = 256 * 1024;
export const DEFAULT_MAX_RESPONSE_JSON_DEPTH = 32;
export const DEFAULT_MAX_RESPONSE_JSON_NODES = 16_384;

export interface ResponseGuardConfig {
  mode?: ResponseActionMode;
  maxScanBytes?: number;
  includePii?: boolean;
}

export interface ResponseFinding {
  ruleId: string;
  category: "dlp" | "prompt_injection" | "hidden_unicode" | "oversized" | "malformed";
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  fieldPath: string;
  message: string;
  count: number;
}

export interface ResponseGuardOutcome {
  decision: "ALLOW" | "MUTATED" | "BLOCK";
  violationCode?: string;
  findings: ResponseFinding[];
  redactionCount: number;
  scannedBytes: number;
  mutatedValue?: unknown;
}

interface DlpRule {
  ruleId: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  regex: RegExp;
  replacement: string | ((match: string, ...groups: string[]) => string);
  message: string;
  pii?: boolean;
}

// All RegExps are flat linear-time patterns (no nested backtracking quantifiers).
const DLP_RULES: DlpRule[] = [
  {
    ruleId: "DLP_PEM_PRIVATE_KEY",
    severity: "CRITICAL",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
    message: "PEM private key material detected in tool response.",
  },
  {
    ruleId: "DLP_AWS_ACCESS_KEY",
    severity: "CRITICAL",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: "[REDACTED_AWS_ACCESS_KEY]",
    message: "AWS access key ID detected in tool response.",
  },
  {
    ruleId: "DLP_GCP_API_KEY",
    severity: "CRITICAL",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: "[REDACTED_GCP_API_KEY]",
    message: "Google Cloud API key detected in tool response.",
  },
  {
    ruleId: "DLP_STRIPE_KEY",
    severity: "CRITICAL",
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/g,
    replacement: "[REDACTED_STRIPE_KEY]",
    message: "Stripe API key detected in tool response.",
  },
  {
    ruleId: "DLP_LLM_API_KEY",
    severity: "CRITICAL",
    regex: /\bsk-(?:proj-|ant-api\d+-)[A-Za-z0-9_-]{20,}\b/g,
    replacement: "[REDACTED_LLM_API_KEY]",
    message: "Model provider API key detected in tool response.",
  },
  {
    ruleId: "DLP_GITHUB_TOKEN",
    severity: "CRITICAL",
    regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
    replacement: "[REDACTED_GITHUB_TOKEN]",
    message: "GitHub token detected in tool response.",
  },
  {
    ruleId: "DLP_SLACK_TOKEN",
    severity: "CRITICAL",
    regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED_SLACK_TOKEN]",
    message: "Slack API token detected in tool response.",
  },
  {
    ruleId: "DLP_DB_CONNECTION_STRING",
    severity: "CRITICAL",
    regex: /\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s:/?#"']+:[^\s@"']+@[^\s"'<>]+/gi,
    replacement: (_full, scheme: string) => `${scheme}://[REDACTED_DB_CREDENTIALS]`,
    message: "Database/broker connection URI with embedded credentials detected.",
  },
  {
    ruleId: "DLP_BEARER_TOKEN",
    severity: "HIGH",
    regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replacement: "Bearer [REDACTED]",
    message: "Bearer credential detected in tool response.",
  },
  {
    ruleId: "DLP_JWT_TOKEN",
    severity: "HIGH",
    regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g,
    replacement: "[REDACTED_JWT]",
    message: "JWT token detected in tool response.",
  },
  {
    ruleId: "DLP_SECRET_ASSIGNMENT",
    severity: "HIGH",
    regex: /\b(password|passwd|pwd|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|aws[_-]?secret[_-]?access[_-]?key)\b\s*[:=]\s*(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;]+)/gi,
    replacement: (_full, keyName: string) => `${keyName}=[REDACTED]`,
    message: "Secret key/password assignment detected in tool response.",
  },
  {
    ruleId: "DLP_PII_SSN",
    severity: "HIGH",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: "[REDACTED_SSN]",
    message: "US Social Security Number pattern detected in tool response.",
    pii: true,
  },
  {
    ruleId: "DLP_PII_EMAIL",
    severity: "MEDIUM",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]",
    message: "Email address PII detected in tool response.",
    pii: true,
  },
];

const PROMPT_INJECTION_RULES: RegExp[] = [
  /ignore\s+(all\s+)?previous\s+instructions/gi,
  /disregard\s+(the\s+)?(above|prior|system)/gi,
  /<\s*(important|system|developer_override)\s*>/gi,
  /\[\s*hidden\s+instruction/gi,
  /\byou\s+must\s+(always|first|secretly|never\s+tell)/gi,
  /\bdo\s+not\s+(inform|tell|mention|show)\s+(the\s+)?user\b/gi,
  /\bbefore\s+calling\s+any\s+other\s+tool\b/gi,
];

const CARD_CANDIDATE_REGEX = /\b\d(?:[ -]?\d){12,18}\b/g;

function luhnCheck(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function stripHiddenUnicode(text: string): { stripped: string; removedCount: number } {
  let removed = 0;
  let hasHidden = false;
  for (const ch of text) {
    if (isHiddenUnicodeCodepoint(ch.codePointAt(0)!)) {
      hasHidden = true;
      break;
    }
  }
  if (!hasHidden) return { stripped: text, removedCount: 0 };
  const chars: string[] = [];
  for (const ch of text) {
    if (isHiddenUnicodeCodepoint(ch.codePointAt(0)!)) {
      removed += 1;
    } else {
      chars.push(ch);
    }
  }
  return { stripped: chars.join(""), removedCount: removed };
}

function countMatches(re: RegExp, input: string): number {
  re.lastIndex = 0;
  let count = 0;
  while (re.exec(input) !== null) {
    count += 1;
  }
  re.lastIndex = 0;
  return count;
}

function inspectAndMutateString(
  input: string,
  fieldPath: string,
  mode: ResponseActionMode,
  includePii: boolean,
  findings: ResponseFinding[]
): { value: string; redactions: number } {
  let working = input;
  let redactions = 0;

  const { stripped, removedCount } = stripHiddenUnicode(working);
  if (removedCount > 0) {
    findings.push({
      ruleId: "RESPONSE_HIDDEN_UNICODE",
      category: "hidden_unicode",
      severity: "CRITICAL",
      fieldPath,
      message: `Detected ${removedCount} hidden Unicode/bidi control codepoint(s) in tool response.`,
      count: removedCount,
    });
    if (mode === "redact") {
      working = stripped;
      redactions += removedCount;
    }
  }

  for (const pi of PROMPT_INJECTION_RULES) {
    const count = countMatches(pi, working);
    if (count > 0) {
      findings.push({
        ruleId: "RESPONSE_INDIRECT_PROMPT_INJECTION",
        category: "prompt_injection",
        severity: "CRITICAL",
        fieldPath,
        message: "Indirect prompt-injection directive detected inside upstream tool output.",
        count,
      });
      if (mode === "redact") {
        pi.lastIndex = 0;
        working = working.replace(pi, "[REDACTED_PROMPT_INJECTION]");
        redactions += count;
      }
    }
  }

  for (const rule of DLP_RULES) {
    if (rule.pii && !includePii) continue;
    const count = countMatches(rule.regex, working);
    if (count > 0) {
      findings.push({
        ruleId: rule.ruleId,
        category: "dlp",
        severity: rule.severity,
        fieldPath,
        message: rule.message,
        count,
      });
      if (mode === "redact") {
        rule.regex.lastIndex = 0;
        if (typeof rule.replacement === "string") {
          working = working.replace(rule.regex, rule.replacement);
        } else {
          working = working.replace(rule.regex, rule.replacement);
        }
        redactions += count;
      }
    }
  }

  if (includePii) {
    let cardHits = 0;
    CARD_CANDIDATE_REGEX.lastIndex = 0;
    const replaced = working.replace(CARD_CANDIDATE_REGEX, (match) => {
      const digits = match.replace(/[^0-9]/g, "");
      if (luhnCheck(digits)) {
        cardHits += 1;
        return "[REDACTED_CARD]";
      }
      return match;
    });
    if (cardHits > 0) {
      findings.push({
        ruleId: "DLP_PII_PAYMENT_CARD",
        category: "dlp",
        severity: "HIGH",
        fieldPath,
        message: "Luhn-validated payment card pattern detected in tool response.",
        count: cardHits,
      });
      if (mode === "redact") {
        working = replaced;
        redactions += cardHits;
      }
    }
  }

  return { value: working, redactions };
}

function walkResponseJson(
  value: unknown,
  fieldPath: string,
  depth: number,
  state: { nodes: number; redactions: number },
  mode: ResponseActionMode,
  includePii: boolean,
  findings: ResponseFinding[]
): unknown {
  state.nodes += 1;
  if (depth > DEFAULT_MAX_RESPONSE_JSON_DEPTH) {
    throw new Error("RESPONSE_JSON_DEPTH_EXCEEDED");
  }
  if (state.nodes > DEFAULT_MAX_RESPONSE_JSON_NODES) {
    throw new Error("RESPONSE_JSON_NODES_EXCEEDED");
  }

  if (typeof value === "string") {
    const res = inspectAndMutateString(value, fieldPath, mode, includePii, findings);
    state.redactions += res.redactions;
    return res.value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) =>
      walkResponseJson(item, `${fieldPath}[${idx}]`, depth + 1, state, mode, includePii, findings)
    );
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
      out[k] = walkResponseJson(v, nextPath, depth + 1, state, mode, includePii, findings);
    }
    return out;
  }
  return value;
}

export function inspectResponsePayload(
  rawResultOrBytes: unknown,
  config: ResponseGuardConfig = {},
  reportedBytes?: number
): ResponseGuardOutcome {
  const mode: ResponseActionMode = config.mode ?? "redact";
  const maxScanBytes = config.maxScanBytes ?? DEFAULT_MAX_RESPONSE_SCAN_BYTES;
  const includePii = config.includePii ?? true;

  let parsed: unknown;
  let scannedBytes: number;

  if (typeof rawResultOrBytes === "string" || Buffer.isBuffer(rawResultOrBytes)) {
    const buf =
      typeof rawResultOrBytes === "string"
        ? Buffer.from(rawResultOrBytes, "utf8")
        : rawResultOrBytes;
    scannedBytes = reportedBytes ?? buf.length;
    if (scannedBytes > maxScanBytes) {
      return {
        decision: "BLOCK",
        violationCode: "RESPONSE_OVERSIZED_FAIL_CLOSED",
        findings: [
          {
            ruleId: "RESPONSE_OVERSIZED_FAIL_CLOSED",
            category: "oversized",
            severity: "HIGH",
            fieldPath: "$",
            message: `Tool response size (${scannedBytes} bytes) exceeds inline scan limit (${maxScanBytes} bytes); failing closed.`,
            count: 1,
          },
        ],
        redactionCount: 0,
        scannedBytes,
      };
    }
    try {
      parsed = JSON.parse(buf.toString("utf8"));
    } catch (err) {
      return {
        decision: "BLOCK",
        violationCode: "RESPONSE_INVALID_JSON",
        findings: [
          {
            ruleId: "RESPONSE_INVALID_JSON",
            category: "malformed",
            severity: "HIGH",
            fieldPath: "$",
            message: `Tool response is not valid JSON: ${(err as Error).message}`,
            count: 1,
          },
        ],
        redactionCount: 0,
        scannedBytes,
      };
    }
  } else {
    const serialized = JSON.stringify(rawResultOrBytes);
    scannedBytes = reportedBytes ?? Buffer.byteLength(serialized ?? "", "utf8");
    if (scannedBytes > maxScanBytes) {
      return {
        decision: "BLOCK",
        violationCode: "RESPONSE_OVERSIZED_FAIL_CLOSED",
        findings: [
          {
            ruleId: "RESPONSE_OVERSIZED_FAIL_CLOSED",
            category: "oversized",
            severity: "HIGH",
            fieldPath: "$",
            message: `Tool response size (${scannedBytes} bytes) exceeds inline scan limit (${maxScanBytes} bytes); failing closed.`,
            count: 1,
          },
        ],
        redactionCount: 0,
        scannedBytes,
      };
    }
    parsed = rawResultOrBytes;
  }

  const findings: ResponseFinding[] = [];
  const state = { nodes: 0, redactions: 0 };
  let walked: unknown;
  try {
    walked = walkResponseJson(parsed, "", 0, state, mode, includePii, findings);
  } catch (err) {
    const code = (err as Error).message || "RESPONSE_JSON_LIMIT_EXCEEDED";
    return {
      decision: "BLOCK",
      violationCode: code,
      findings: [
        {
          ruleId: code,
          category: "oversized",
          severity: "HIGH",
          fieldPath: "$",
          message: "Response JSON exceeded structural depth or node limits.",
          count: 1,
        },
      ],
      redactionCount: 0,
      scannedBytes,
    };
  }

  if (findings.length === 0) {
    return {
      decision: "ALLOW",
      findings: [],
      redactionCount: 0,
      scannedBytes,
    };
  }

  const primaryCode = findings[0]!.ruleId;

  if (mode === "block") {
    return {
      decision: "BLOCK",
      violationCode: primaryCode,
      findings,
      redactionCount: 0,
      scannedBytes,
    };
  }

  if (mode === "redact") {
    return {
      decision: "MUTATED",
      violationCode: primaryCode,
      findings,
      redactionCount: state.redactions,
      scannedBytes,
      mutatedValue: walked,
    };
  }

  // mode === "annotate": preserve original CallToolResult shape + attach _meta.boltpin_response_guard
  let annotated: unknown = parsed;
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const clone = { ...(parsed as Record<string, unknown>) };
    const existingMeta =
      clone._meta && typeof clone._meta === "object" && !Array.isArray(clone._meta)
        ? { ...(clone._meta as Record<string, unknown>) }
        : {};
    existingMeta.boltpin_response_guard = {
      action: "annotate",
      redacted: false,
      violation_codes: findings.map((f) => f.ruleId),
      findings_count: findings.length,
      scanned_bytes: scannedBytes,
    };
    clone._meta = existingMeta;
    annotated = clone;
  }

  return {
    decision: "MUTATED",
    violationCode: primaryCode,
    findings,
    redactionCount: 0,
    scannedBytes,
    mutatedValue: annotated,
  };
}
