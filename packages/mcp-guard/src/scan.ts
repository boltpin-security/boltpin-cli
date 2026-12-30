// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { McpToolDefinition } from "./jcs.js";
import {
  analyzeToolDefinition,
  detectCrossServerShadowing,
  type Mcp03Finding,
  type RiskSeverity,
  type ToolSecurityReport,
} from "./owasp-mcp03.js";
import { spawnMcpProcess, Utf8LineBuffer } from "./spawn.js";

export interface DiscoveredServer {
  sourceClient: string;
  configPath: string;
  serverName: string;
  command?: string;
  args: string[];
  url?: string;
  wrappedByBoltpin: boolean;
  envKeys: string[];
  plaintextSecretEnvKeys: string[];
  plaintextSecretCount: number;
  toolsInspected: number;
  highestSeverity: RiskSeverity | "NONE";
  toolReports: ToolSecurityReport[];
  configFindings: Mcp03Finding[];
  probeStatus: "skipped-passive" | "probed-ok" | "probe-failed";
  probeError?: string;
}

export interface ScanReport {
  scannedAtRfc3339: string;
  mode: "passive" | "probe";
  configsChecked: number;
  configsFound: number;
  configParseWarnings: Array<{ configPath: string; reason: string }>;
  servers: DiscoveredServer[];
  crossServerFindings: Mcp03Finding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    unwrappedServers: number;
    plaintextSecretEnvVars: number;
    plaintextSecrets: number;
  };
}

export interface ScanOptions {
  configPaths?: string[];
  manifestPaths?: Array<{ server?: string; path: string }>;
  probe?: boolean;
  probeTimeoutMs?: number;
  cwd?: string;
  homeDir?: string;
  platform?: NodeJS.Platform;
}

const SECRET_KEY_RE =
  /(secret|token|password|passwd|api_?key|private_?key|credential|auth|bearer|(^|[_-])pat($|[_-])|session)/i;
const PLACEHOLDER_RE = /^(?:\$\{[^}]+\}|<[^>]+>|your[-_].*|changeme)$/i;
const EMBEDDED_URI_CRED_RE = /\b([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@)/i;
const URI_USERINFO_RE = /(\b[a-z][a-z0-9+.-]*:\/\/)[^/?#@\s]+@/gi;
const SECRET_QUERY_PARAM_RE = /([?&;])([^=&#;\s]+)=([^&#;\s]*)/g;
const SECRET_VALUE_PREFIX_RE =
  /(?:AKIA[0-9A-Z]{16}|github_pat_[A-Za-z0-9_]{10,}|ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{8,}|sk_live_[A-Za-z0-9_-]{8,}|sk-live-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIzaSy[A-Za-z0-9_-]{10,})/;

const SECRET_FLAG_RE =
  /^--?(?:token|api[-_]?key|key|secret|password|passwd|auth|authorization|bearer(?:[-_]?token)?|client[-_]?secret|access[-_]?token|refresh[-_]?token|pat|credential)$/i;
const HEADER_FLAG_RE = /^(?:-H|--header)$/i;

function classifyEnvSecret(
  key: string,
  rawVal: unknown
): "secret_key_name" | "embedded_uri_credential" | "secret_value_pattern" | null {
  if (typeof rawVal !== "string") return null;
  const trimmed = rawVal.trim();
  if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return null;

  const uriMatch = EMBEDDED_URI_CRED_RE.exec(trimmed);
  if (uriMatch) {
    const pwd = (uriMatch[2] ?? "").trim();
    if (pwd.length > 0 && !PLACEHOLDER_RE.test(pwd)) {
      return "embedded_uri_credential";
    }
  }
  if (SECRET_VALUE_PREFIX_RE.test(trimmed)) {
    return "secret_value_pattern";
  }
  if (SECRET_KEY_RE.test(key)) {
    return "secret_key_name";
  }
  return null;
}

function isSensitiveFieldName(name: string): boolean {
  return SECRET_KEY_RE.test(name) || /(^|[_-])key($|[_-])/i.test(name);
}

function isSensitiveHeaderName(name: string): boolean {
  return (
    isSensitiveFieldName(name) ||
    /^(?:proxy-authorization|cookie|set-cookie)$/i.test(name) ||
    /^x-[\w-]*(?:token|key|secret|auth)$/i.test(name)
  );
}

function isSecretPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (PLACEHOLDER_RE.test(trimmed)) return true;
  return PLACEHOLDER_RE.test(trimmed.replace(/^(?:bearer|basic)\s+/i, ""));
}

function hasSensitiveQueryValue(value: string): boolean {
  SECRET_QUERY_PARAM_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = SECRET_QUERY_PARAM_RE.exec(value)) !== null) {
    let key = match[2] ?? "";
    try {
      key = decodeURIComponent(key.replace(/\+/g, " "));
    } catch {
      // Keep the original key if it contains malformed percent escapes.
    }
    const queryValue = match[3] ?? "";
    if (isSensitiveFieldName(key) && queryValue.length > 0 && !isSecretPlaceholder(queryValue)) {
      return true;
    }
  }
  return false;
}

function hasUriCredentials(value: string): boolean {
  const match = EMBEDDED_URI_CRED_RE.exec(value);
  const password = match?.[2] ?? "";
  return password.length > 0 && !isSecretPlaceholder(password);
}

function hasSecretTokenPrefix(value: string): boolean {
  SECRET_VALUE_PREFIX_RE.lastIndex = 0;
  return SECRET_VALUE_PREFIX_RE.test(value);
}

function hasStaticCredential(value: string): boolean {
  return (
    value.trim().length > 0 &&
    !isSecretPlaceholder(value) &&
    (hasUriCredentials(value) || hasSensitiveQueryValue(value) || hasSecretTokenPrefix(value))
  );
}

export function redactSensitiveText(value: string): string {
  return value
    .replace(URI_USERINFO_RE, "$1[REDACTED]@")
    .replace(SECRET_QUERY_PARAM_RE, (whole, separator: string, key: string, queryValue: string) => {
      let decodedKey = key;
      try {
        decodedKey = decodeURIComponent(key.replace(/\+/g, " "));
      } catch {
        // Preserve malformed query parameter names while still applying known matches.
      }
      return isSensitiveFieldName(decodedKey) && queryValue.length > 0
        ? `${separator}${key}=[REDACTED]`
        : whole;
    })
    .replace(SECRET_VALUE_PREFIX_RE, "[REDACTED]");
}

function parseHeaderArgument(value: string): { name: string; value: string } | null {
  const separator = value.indexOf(":");
  if (separator <= 0) return null;
  return { name: value.slice(0, separator).trim(), value: value.slice(separator + 1).trim() };
}

function redactHeaderArgument(value: string): string {
  const header = parseHeaderArgument(value);
  if (!header) return redactSensitiveText(value);
  const sanitized = isSensitiveHeaderName(header.name)
    ? "[REDACTED]"
    : redactSensitiveText(header.value);
  return `${value.slice(0, value.indexOf(":") + 1)} ${sanitized}`;
}

export interface ArgumentSecret {
  index: number;
  flag?: string;
}

export function sanitizeCommandArgs(args: string[]): { args: string[]; secrets: ArgumentSecret[] } {
  const sanitized = [...args];
  const secretPositions = new Map<number, string | undefined>();
  const secretValueIndexes = new Set<number>();

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    const equalIndex = arg.startsWith("-") ? arg.indexOf("=") : -1;
    const flag = equalIndex > 0 ? arg.slice(0, equalIndex) : arg;
    const flagValue = equalIndex > 0 ? arg.slice(equalIndex + 1) : undefined;

    if (HEADER_FLAG_RE.test(flag)) {
      if (flagValue !== undefined) {
        const header = parseHeaderArgument(flagValue);
        const isSecret = header
          ? (isSensitiveHeaderName(header.name) && !isSecretPlaceholder(header.value)) || hasStaticCredential(header.value)
          : hasStaticCredential(flagValue);
        if (isSecret) secretPositions.set(i, flag);
        sanitized[i] = `${flag}=${redactHeaderArgument(flagValue)}`;
      } else if (i + 1 < args.length) {
        const headerValue = args[i + 1] ?? "";
        const header = parseHeaderArgument(headerValue);
        const isSecret = header
          ? (isSensitiveHeaderName(header.name) && !isSecretPlaceholder(header.value)) || hasStaticCredential(header.value)
          : hasStaticCredential(headerValue);
        if (isSecret) {
          secretPositions.set(i + 1, flag);
          secretValueIndexes.add(i + 1);
        }
        sanitized[i + 1] = redactHeaderArgument(headerValue);
      }
      continue;
    }

    if (SECRET_FLAG_RE.test(flag)) {
      if (flagValue !== undefined) {
        if (flagValue.length > 0 && !isSecretPlaceholder(flagValue)) secretPositions.set(i, flag);
        sanitized[i] = `${flag}=${flagValue.length > 0 ? "[REDACTED]" : ""}`;
      } else if (i + 1 < args.length && !(args[i + 1] ?? "").startsWith("--")) {
        const value = args[i + 1] ?? "";
        if (value.length > 0 && !isSecretPlaceholder(value)) {
          secretPositions.set(i + 1, flag);
          secretValueIndexes.add(i + 1);
        }
        sanitized[i + 1] = value.length > 0 ? "[REDACTED]" : value;
      }
      continue;
    }

    if (secretValueIndexes.has(i)) continue;
    if (hasStaticCredential(arg)) secretPositions.set(i, undefined);
    sanitized[i] = redactSensitiveText(arg);
  }

  return {
    args: sanitized,
    secrets: [...secretPositions].map(([index, flag]) => ({ index, flag })),
  };
}

function collectStaticSecretPaths(value: unknown, prefix: string): string[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const paths: string[] = [];
  for (const [key, child] of Object.entries(value)) {
    const childPath = prefix ? `${prefix}.${key}` : key;
    if (typeof child === "string") {
      if (
        (isSensitiveFieldName(key) && child.trim().length > 0 && !isSecretPlaceholder(child)) ||
        hasStaticCredential(child)
      ) {
        paths.push(childPath);
      }
    } else if (child && typeof child === "object") {
      paths.push(...collectStaticSecretPaths(child, childPath));
    }
  }
  return paths;
}

function collectHttpHeaderSecretPaths(value: unknown): string[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  const paths: string[] = [];
  for (const [name, rawValue] of Object.entries(value)) {
    if (typeof rawValue !== "string") continue;
    if (
      (isSensitiveHeaderName(name) && rawValue.trim().length > 0 && !isSecretPlaceholder(rawValue)) ||
      hasStaticCredential(rawValue)
    ) {
      paths.push(name);
    }
  }
  return paths;
}

function collectEnvKeys(entry: Record<string, unknown>): string[] {
  const keys = new Set<string>();
  const env = entry.env;
  if (env && typeof env === "object" && !Array.isArray(env)) {
    for (const key of Object.keys(env)) keys.add(key);
  }
  if (Array.isArray(entry.env_vars)) {
    for (const key of entry.env_vars) if (typeof key === "string") keys.add(key);
  }
  if (typeof entry.bearer_token_env_var === "string") keys.add(entry.bearer_token_env_var);
  if (entry.env_http_headers && typeof entry.env_http_headers === "object") {
    for (const key of Object.values(entry.env_http_headers)) if (typeof key === "string") keys.add(key);
  }
  return [...keys];
}

class TomlConfigParseError extends Error {
  constructor(
    readonly line: number,
    readonly reason: string
  ) {
    super(reason);
  }
}

interface TomlStatement {
  line: number;
  text: string;
}

function splitTomlStatements(source: string): TomlStatement[] {
  const statements: TomlStatement[] = [];
  let current = "";
  let startLine = 1;
  let line = 1;
  let depth = 0;
  let quote: "'" | '"' | "'''" | '"""' | null = null;
  let escaped = false;

  const pushCurrent = () => {
    const text = current.trim();
    if (text) statements.push({ line: startLine, text });
    current = "";
  };

  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i]!;
    if (!current.trim() && ch !== "\n" && ch !== "\r" && ch !== " " && ch !== "\t") {
      startLine = line;
    }

    if (quote) {
      if (quote.length === 3) {
        if (source.startsWith(quote, i)) {
          current += quote;
          i += 2;
          quote = null;
          continue;
        }
        current += ch;
        if (ch === "\n") line += 1;
        continue;
      }
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (quote === '"' && ch === "\\") {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      } else if (ch === "\n") {
        throw new TomlConfigParseError(line, "newline inside a single-line string");
      }
      if (ch === "\n") line += 1;
      continue;
    }

    if (ch === "#") {
      while (i < source.length && source[i] !== "\n") i += 1;
      if (i < source.length) {
        if (depth === 0) pushCurrent();
        else current += " ";
        line += 1;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      const triple = source.startsWith(ch.repeat(3), i);
      quote = triple ? (ch.repeat(3) as "'''" | '"""') : (ch as "'" | '"');
      const width = triple ? 3 : 1;
      current += ch.repeat(width);
      i += width - 1;
      continue;
    }

    if (ch === "[" || ch === "{") depth += 1;
    if (ch === "]" || ch === "}") {
      depth -= 1;
      if (depth < 0) throw new TomlConfigParseError(line, "unexpected closing bracket");
    }

    if (ch === "\n") {
      line += 1;
      if (depth === 0) pushCurrent();
      else current += " ";
      continue;
    }
    if (ch !== "\r") current += ch;
  }

  if (quote) throw new TomlConfigParseError(line, "unterminated string");
  if (depth !== 0) throw new TomlConfigParseError(line, "unbalanced array or inline table");
  pushCurrent();
  return statements;
}

interface TomlCursor {
  text: string;
  index: number;
  line: number;
}

function tomlFail(cursor: TomlCursor, reason: string): never {
  throw new TomlConfigParseError(cursor.line, reason);
}

function skipTomlWhitespace(cursor: TomlCursor): void {
  while (/\s/.test(cursor.text[cursor.index] ?? "")) cursor.index += 1;
}

function parseTomlString(cursor: TomlCursor): string {
  const quote = cursor.text[cursor.index];
  if (quote !== '"' && quote !== "'") return tomlFail(cursor, "expected a quoted string");
  const triple = cursor.text.startsWith(quote.repeat(3), cursor.index);
  const delimiter = triple ? quote.repeat(3) : quote;
  cursor.index += delimiter.length;
  let value = "";

  while (cursor.index < cursor.text.length) {
    if (cursor.text.startsWith(delimiter, cursor.index)) {
      cursor.index += delimiter.length;
      if (triple && value.startsWith("\n")) value = value.slice(1);
      return value;
    }
    const ch = cursor.text[cursor.index++]!;
    if (quote === "'" || ch !== "\\") {
      value += ch;
      continue;
    }
    const escape = cursor.text[cursor.index++];
    const simpleEscapes: Record<string, string> = {
      b: "\b",
      t: "\t",
      n: "\n",
      f: "\f",
      r: "\r",
      '"': '"',
      "\\": "\\",
    };
    if (escape && Object.hasOwn(simpleEscapes, escape)) {
      value += simpleEscapes[escape];
      continue;
    }
    if (escape === "u" || escape === "U") {
      const digits = escape === "u" ? 4 : 8;
      const hex = cursor.text.slice(cursor.index, cursor.index + digits);
      if (!new RegExp(`^[0-9a-fA-F]{${digits}}$`).test(hex)) {
        return tomlFail(cursor, "invalid Unicode escape");
      }
      const codePoint = Number.parseInt(hex, 16);
      if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) {
        return tomlFail(cursor, "invalid Unicode code point");
      }
      value += String.fromCodePoint(codePoint);
      cursor.index += digits;
      continue;
    }
    return tomlFail(cursor, "invalid string escape");
  }
  return tomlFail(cursor, "unterminated string");
}

function parseTomlKeyPath(text: string, line: number): string[] {
  const cursor: TomlCursor = { text, index: 0, line };
  const keys: string[] = [];
  while (cursor.index < cursor.text.length) {
    skipTomlWhitespace(cursor);
    const ch = cursor.text[cursor.index];
    let key: string;
    if (ch === '"' || ch === "'") key = parseTomlString(cursor);
    else {
      const match = /^[A-Za-z0-9_-]+/.exec(cursor.text.slice(cursor.index));
      if (!match) return tomlFail(cursor, "invalid table or key name");
      key = match[0];
      cursor.index += key.length;
    }
    keys.push(key);
    skipTomlWhitespace(cursor);
    if (cursor.index === cursor.text.length) break;
    if (cursor.text[cursor.index] !== ".") return tomlFail(cursor, "expected a dotted key separator");
    cursor.index += 1;
  }
  if (keys.length === 0) return tomlFail(cursor, "empty table or key name");
  return keys;
}

function parseTomlValue(cursor: TomlCursor): unknown {
  skipTomlWhitespace(cursor);
  const ch = cursor.text[cursor.index];
  if (ch === '"' || ch === "'") return parseTomlString(cursor);

  if (ch === "[") {
    cursor.index += 1;
    const values: unknown[] = [];
    skipTomlWhitespace(cursor);
    while (cursor.index < cursor.text.length && cursor.text[cursor.index] !== "]") {
      values.push(parseTomlValue(cursor));
      skipTomlWhitespace(cursor);
      if (cursor.text[cursor.index] === ",") {
        cursor.index += 1;
        skipTomlWhitespace(cursor);
      } else if (cursor.text[cursor.index] !== "]") {
        return tomlFail(cursor, "expected a comma or closing array bracket");
      }
    }
    if (cursor.text[cursor.index] !== "]") return tomlFail(cursor, "unterminated array");
    cursor.index += 1;
    return values;
  }

  if (ch === "{") {
    cursor.index += 1;
    const record: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    skipTomlWhitespace(cursor);
    while (cursor.index < cursor.text.length && cursor.text[cursor.index] !== "}") {
      const keyStart = cursor.index;
      let nesting = 0;
      let quote: "'" | '"' | null = null;
      let escaped = false;
      while (cursor.index < cursor.text.length) {
        const current = cursor.text[cursor.index]!;
        if (quote) {
          if (escaped) escaped = false;
          else if (quote === '"' && current === "\\") escaped = true;
          else if (current === quote) quote = null;
        } else if (current === '"' || current === "'") quote = current;
        else if (current === "[") nesting += 1;
        else if (current === "]") nesting -= 1;
        else if (current === "=" && nesting === 0) break;
        cursor.index += 1;
      }
      if (cursor.text[cursor.index] !== "=") return tomlFail(cursor, "expected key/value pair in inline table");
      const keyText = cursor.text.slice(keyStart, cursor.index).trim();
      cursor.index += 1;
      const keys = parseTomlKeyPath(keyText, cursor.line);
      const value = parseTomlValue(cursor);
      setTomlValue(record, keys, value, cursor);
      skipTomlWhitespace(cursor);
      if (cursor.text[cursor.index] === ",") {
        cursor.index += 1;
        skipTomlWhitespace(cursor);
      } else if (cursor.text[cursor.index] !== "}") {
        return tomlFail(cursor, "expected a comma or closing inline table brace");
      }
    }
    if (cursor.text[cursor.index] !== "}") return tomlFail(cursor, "unterminated inline table");
    cursor.index += 1;
    return record;
  }

  const start = cursor.index;
  while (cursor.index < cursor.text.length && !/[\s,\]}]/.test(cursor.text[cursor.index]!)) {
    cursor.index += 1;
  }
  const bare = cursor.text.slice(start, cursor.index);
  if (bare === "true") return true;
  if (bare === "false") return false;
  if (/^[+-]?(?:inf|nan)$/i.test(bare)) return Number(bare);
  const normalizedNumber = bare.replace(/_/g, "");
  if (/^[+-]?(?:0x[0-9a-f]+|0o[0-7]+|0b[01]+|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?|\d{4}-\d\d-\d\d(?:[Tt ].*)?)$/i.test(normalizedNumber)) {
    if (/^\d{4}-\d\d-\d\d/i.test(normalizedNumber)) return bare;
    const numeric = Number(normalizedNumber);
    if (!Number.isNaN(numeric)) return numeric;
  }
  if (bare.length > 0) return bare;
  return tomlFail(cursor, "expected a value");
}

function setTomlValue(
  target: Record<string, unknown>,
  keys: string[],
  value: unknown,
  cursor: TomlCursor
): void {
  let current = target;
  for (const key of keys.slice(0, -1)) {
    const next = current[key];
    if (next && typeof next === "object" && !Array.isArray(next)) {
      current = next as Record<string, unknown>;
    } else if (next === undefined) {
      const child: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      current[key] = child;
      current = child;
    } else {
      return tomlFail(cursor, "key conflicts with an existing value");
    }
  }
  const leaf = keys[keys.length - 1]!;
  if (Object.hasOwn(current, leaf)) return tomlFail(cursor, "duplicate key");
  current[leaf] = value;
}

function parseTomlConfig(source: string): Record<string, unknown> {
  const root: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  let currentTable = root;

  for (const statement of splitTomlStatements(source)) {
    const text = statement.text;
    if (text.startsWith("[")) {
      const isArrayTable = text.startsWith("[[");
      const close = isArrayTable ? "]]" : "]";
      if (!text.endsWith(close)) throw new TomlConfigParseError(statement.line, "malformed table header");
      const inner = text.slice(isArrayTable ? 2 : 1, -close.length);
      const pathParts = parseTomlKeyPath(inner, statement.line);
      if (isArrayTable) {
        const parent = pathParts.slice(0, -1);
        const parentTable = parent.reduce<Record<string, unknown>>((table, key) => {
          const child = table[key];
          if (child && typeof child === "object" && !Array.isArray(child)) return child as Record<string, unknown>;
          if (child === undefined) {
            const created: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
            table[key] = created;
            return created;
          }
          throw new TomlConfigParseError(statement.line, "table conflicts with an existing value");
        }, root);
        const leaf = pathParts[pathParts.length - 1]!;
        const existing = parentTable[leaf];
        if (existing !== undefined && !Array.isArray(existing)) {
          throw new TomlConfigParseError(statement.line, "array table conflicts with an existing value");
        }
        const array = (existing ?? []) as unknown[];
        const table: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
        array.push(table);
        parentTable[leaf] = array;
        currentTable = table;
      } else {
        currentTable = pathParts.reduce<Record<string, unknown>>((table, key) => {
          const child = table[key];
          if (child && typeof child === "object" && !Array.isArray(child)) return child as Record<string, unknown>;
          if (child === undefined) {
            const created: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
            table[key] = created;
            return created;
          }
          if (Array.isArray(child) && child.length > 0) {
            const last = child[child.length - 1];
            if (last && typeof last === "object" && !Array.isArray(last)) return last as Record<string, unknown>;
          }
          throw new TomlConfigParseError(statement.line, "table conflicts with an existing value");
        }, root);
      }
      continue;
    }

    const cursor: TomlCursor = { text, index: 0, line: statement.line };
    let keyEnd = 0;
    let quote: "'" | '"' | null = null;
    let escaped = false;
    let nesting = 0;
    for (; keyEnd < text.length; keyEnd += 1) {
      const ch = text[keyEnd]!;
      if (quote) {
        if (escaped) escaped = false;
        else if (quote === '"' && ch === "\\") escaped = true;
        else if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "[" || ch === "{") nesting += 1;
      else if (ch === "]" || ch === "}") nesting -= 1;
      else if (ch === "=" && nesting === 0) break;
    }
    if (keyEnd === text.length) throw new TomlConfigParseError(statement.line, "expected key/value assignment");
    const keys = parseTomlKeyPath(text.slice(0, keyEnd).trim(), statement.line);
    cursor.index = keyEnd + 1;
    const value = parseTomlValue(cursor);
    skipTomlWhitespace(cursor);
    if (cursor.index !== cursor.text.length) tomlFail(cursor, "unexpected text after value");
    setTomlValue(currentTable, keys, value, cursor);
  }

  return root;
}

function parseConfigFile(
  configPath: string,
  contents: string
): { entries: Record<string, unknown>; reason?: string } {
  if (path.extname(configPath).toLowerCase() === ".toml") {
    try {
      const parsed = parseTomlConfig(contents);
      const servers = parsed.mcp_servers;
      return {
        entries: servers && typeof servers === "object" && !Array.isArray(servers)
          ? (servers as Record<string, unknown>)
          : {},
      };
    } catch (error) {
      if (error instanceof TomlConfigParseError) {
        return { entries: {}, reason: `invalid TOML at line ${error.line}: ${error.reason}` };
      }
      return { entries: {}, reason: "invalid TOML syntax" };
    }
  }

  try {
    const parsed = JSON.parse(contents) as Record<string, unknown>;
    const entries =
      parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)
        ? parsed.mcpServers
        : parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)
          ? parsed.servers
          : {};
    return { entries: entries as Record<string, unknown> };
  } catch {
    return { entries: {}, reason: "invalid JSON syntax" };
  }
}

export function getDefaultClientConfigCandidates(
  homeDir: string = os.homedir(),
  cwd: string = process.cwd(),
  platform: NodeJS.Platform = process.platform
): Array<{ client: string; path: string }> {
  const candidates: Array<{ client: string; path: string }> = [
    { client: "Antigravity (workspace)", path: path.join(cwd, ".agents", "mcp_config.json") },
    { client: "Antigravity (user)", path: path.join(homeDir, ".gemini", "antigravity", "mcp_config.json") },
    { client: "Cursor", path: path.join(homeDir, ".cursor", "mcp.json") },
    { client: "Cursor (workspace)", path: path.join(cwd, ".cursor", "mcp.json") },
    { client: "Claude Code (global)", path: path.join(homeDir, ".claude.json") },
    { client: "Claude Code (project)", path: path.join(cwd, ".mcp.json") },
    { client: "Codex (user)", path: path.join(homeDir, ".codex", "config.toml") },
    { client: "Codex (workspace)", path: path.join(cwd, ".codex", "config.toml") },
    { client: "VS Code (workspace)", path: path.join(cwd, ".vscode", "mcp.json") },
  ];

  if (platform === "win32") {
    const appData = process.env.APPDATA || path.join(homeDir, "AppData", "Roaming");
    candidates.push(
      { client: "Claude Desktop", path: path.join(appData, "Claude", "claude_desktop_config.json") },
      { client: "VS Code (user)", path: path.join(appData, "Code", "User", "mcp.json") }
    );
  } else if (platform === "darwin") {
    candidates.push(
      {
        client: "Claude Desktop",
        path: path.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      },
      {
        client: "VS Code (user)",
        path: path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json"),
      }
    );
  } else {
    candidates.push(
      { client: "Claude Desktop", path: path.join(homeDir, ".config", "Claude", "claude_desktop_config.json") },
      { client: "VS Code (user)", path: path.join(homeDir, ".config", "Code", "User", "mcp.json") }
    );
  }

  // Deduplicate exact normalized paths
  const seen = new Set<string>();
  return candidates.filter((c) => {
    const norm = path.resolve(c.path);
    if (seen.has(norm)) return false;
    seen.add(norm);
    return true;
  });
}

const GUARD_PACKAGE_NAMES = new Set([
  "mcp-guard",
  "boltpin",
  "@boltpin-security/cli",
  "@boltpin-security/mcp-guard",
]);

function isGuardExecutable(token: string): boolean {
  const normalized = token.trim().replace(/^['"]|['"]$/g, "");
  if (!normalized) return false;
  if (GUARD_PACKAGE_NAMES.has(normalized.toLowerCase())) return true;
  const segments = normalized.split(/[\\/]+/).filter(Boolean);
  const basename = (segments.at(-1) ?? "").toLowerCase().replace(/\.(?:cmd|bat|exe)$/i, "");
  if (basename === "boltpin-mcp-guard" || basename === "mcp-guard" || basename === "boltpin") return true;
  return basename === "cli.js" && segments.some((segment) => segment.toLowerCase() === "mcp-guard");
}

function splitCommandLine(value: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaped = false;
  for (const ch of value) {
    if (escaped) {
      current += ch;
      escaped = false;
    } else if (quote === '"' && ch === "\\") {
      escaped = true;
    } else if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current) tokens.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current) tokens.push(current);
  return tokens;
}

function launcherTarget(
  args: string[],
  valueOptions: Set<string>,
  booleanOptions: Set<string>,
  valueOptionPrefixes: string[] = []
): string[] | null {
  let index = 0;
  while (index < args.length) {
    const token = args[index] ?? "";
    if (token === "--") return args.slice(index + 1);
    if (!token.startsWith("-")) return args.slice(index);
    const equalsIndex = token.indexOf("=");
    const option = equalsIndex > 0 ? token.slice(0, equalsIndex) : token;
    if (equalsIndex > 0 && (valueOptions.has(option) || valueOptionPrefixes.some((prefix) => option.startsWith(prefix)))) {
      index += 1;
      continue;
    }
    if (booleanOptions.has(option)) {
      index += 1;
      continue;
    }
    if (valueOptions.has(option)) {
      if (index + 1 >= args.length) return null;
      index += 2;
      continue;
    }
    return null;
  }
  return [];
}

function isWrappedCommand(command?: string, args: string[] = [], depth = 0): boolean {
  if (!command || depth > 5) return false;
  if (isGuardExecutable(command)) return true;

  const executable = command.split(/[\\/]+/).at(-1)?.toLowerCase().replace(/\.exe$/i, "") ?? "";
  if (executable === "env") {
    let index = 0;
    while (index < args.length) {
      const token = args[index] ?? "";
      if (token === "--") {
        index += 1;
        break;
      }
      const equalsIndex = token.indexOf("=");
      const option = equalsIndex > 0 ? token.slice(0, equalsIndex) : token;
      if (["-u", "--unset", "-C", "--chdir", "-a", "--argv0"].includes(option)) {
        index += equalsIndex > 0 ? 1 : Math.min(2, args.length - index);
        continue;
      }
      if (option === "-S" || option === "--split-string") {
        const splitValue = equalsIndex > 0 ? token.slice(equalsIndex + 1) : args[index + 1] ?? "";
        const splitTokens = splitCommandLine(splitValue);
        return splitTokens.length > 0
          ? isWrappedCommand(splitTokens[0], [...splitTokens.slice(1), ...args.slice(index + (equalsIndex > 0 ? 1 : 2))], depth + 1)
          : false;
      }
      if (["-i", "--ignore-environment", "-0", "--null", "-v", "--debug"].includes(option)) {
        index += 1;
        continue;
      }
      if (token.startsWith("-") && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
        return false;
      }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
        index += 1;
        continue;
      }
      break;
    }
    return index < args.length ? isWrappedCommand(args[index], args.slice(index + 1), depth + 1) : false;
  }

  if (executable === "cmd") {
    let switchIndex = -1;
    for (let index = 0; index < args.length; index += 1) {
      const token = args[index] ?? "";
      if (/^\/(?:c|k)$/i.test(token)) {
        switchIndex = index;
        break;
      }
      if (!/^\/(?:d|s|q|a|u)$/i.test(token)) return false;
    }
    if (switchIndex < 0 || switchIndex + 1 >= args.length) return false;
    const tail = args.slice(switchIndex + 1);
    const commandTokens = tail.length === 1 ? splitCommandLine(tail[0] ?? "") : tail.flatMap((part) => splitCommandLine(part));
    return commandTokens.length > 0
      ? isWrappedCommand(commandTokens[0], commandTokens.slice(1), depth + 1)
      : false;
  }

  if (executable === "npx" || executable === "pnpx" || executable === "bunx") {
    const target = launcherTarget(
      args,
      new Set(["-p", "--package", "--cache", "--registry", "--userconfig", "--prefix", "--shell", "--node-options", "--loglevel"]),
      new Set(["-y", "--yes", "--no", "--offline", "--prefer-offline", "--prefer-online", "--quiet", "--silent", "-q", "--ignore-existing"])
    );
    if (!target || target.length === 0) return false;
    return isGuardExecutable(target[0] ?? "");
  }

  if (executable === "pnpm") {
    const actionArgs = launcherTarget(
      args,
      new Set(["-C", "--dir", "-F", "--filter", "--config-dir"]),
      new Set(["-w", "--workspace-root", "-r", "--recursive", "--silent"]),
      ["--config."]
    );
    if (!actionArgs || actionArgs.length === 0) return false;
    const action = actionArgs[0];
    const tail = actionArgs.slice(1);
    if (action === "exec") {
      const target = launcherTarget(
        tail,
        new Set(["-F", "--filter", "--workspace-concurrency", "--reporter"]),
        new Set(["-r", "--recursive", "--parallel", "--shell-mode", "-c"])
      );
      return Boolean(target && target.length > 0 && isGuardExecutable(target[0] ?? ""));
    }
    if (action !== "dlx") return false;
    const target = launcherTarget(
      tail,
      new Set(["-p", "--package", "--allow-build"]),
      new Set(["--silent", "--shell-mode"])
    );
    return Boolean(target && target.length > 0 && isGuardExecutable(target[0] ?? ""));
  }

  if (executable === "node" || executable === "nodejs" || executable === "node.exe") {
    const takesValue = new Set(["-r", "--require", "--loader", "--import", "--inspect-port", "--conditions"]);
    const booleanOptions = new Set([
      "--enable-source-maps", "--trace-warnings", "--no-warnings", "--inspect", "--inspect-brk",
      "--inspect-wait", "--experimental-strip-types", "--experimental-transform-types", "--test",
    ]);
    let index = 0;
    while (index < args.length) {
      const token = args[index] ?? "";
      if (token === "--") {
        index += 1;
        break;
      }
      if (takesValue.has(token)) {
        index += Math.min(2, args.length - index);
        continue;
      }
      if (token.startsWith("--")) {
        if (token.includes("=")) {
          index += 1;
          continue;
        }
        if (token === "-e" || token === "--eval" || token === "-p" || token === "--print") return false;
        if (booleanOptions.has(token)) {
          index += 1;
          continue;
        }
        return false;
      }
      if (/^-[A-Za-z]/.test(token)) {
        if (["-e", "-p", "-c"].includes(token)) return false;
        if (["-r"].includes(token)) {
          index += Math.min(2, args.length - index);
          continue;
        }
        return false;
      }
      return isGuardExecutable(token);
    }
    return index < args.length && isGuardExecutable(args[index] ?? "");
  }

  return false;
}

export function extractToolsFromManifest(rawJson: unknown): McpToolDefinition[] {
  if (Array.isArray(rawJson)) {
    return rawJson.filter((t): t is McpToolDefinition => Boolean(t && typeof t === "object" && "name" in t));
  }
  if (rawJson && typeof rawJson === "object") {
    const obj = rawJson as Record<string, unknown>;
    if (Array.isArray(obj.tools)) {
      return obj.tools.filter((t): t is McpToolDefinition => Boolean(t && typeof t === "object" && "name" in t));
    }
    if (obj.result && typeof obj.result === "object" && Array.isArray((obj.result as Record<string, unknown>).tools)) {
      return ((obj.result as Record<string, unknown>).tools as unknown[]).filter(
        (t): t is McpToolDefinition => Boolean(t && typeof t === "object" && "name" in t)
      );
    }
  }
  return [];
}

async function probeStdioServer(
  command: string,
  args: string[],
  timeoutMs: number
): Promise<{ tools: McpToolDefinition[]; error?: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const child = spawnMcpProcess(command, args);
    const lineBuf = new Utf8LineBuffer();
    let stderrText = "";

    const finish = (tools: McpToolDefinition[], error?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.stdin?.destroy();
        child.kill("SIGKILL");
      } catch {
        // best-effort child teardown
      }
      resolve({ tools, error });
    };

    const timer = setTimeout(() => {
      finish([], `Probe timed out after ${timeoutMs}ms`);
    }, timeoutMs);

    child.on("error", (err) => finish([], err.message));
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrText.length < 1024) {
        stderrText += chunk.toString("utf8");
      }
    });

    child.stdout?.on("data", (chunk: Buffer) => {
      for (const line of lineBuf.push(chunk)) {
        if (!line.trim()) continue;
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(line) as Record<string, unknown>;
        } catch {
          continue;
        }
        if (msg.id === "boltpin-probe-init") {
          child.stdin?.write(
            `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`
          );
          child.stdin?.write(
            `${JSON.stringify({ jsonrpc: "2.0", id: "boltpin-probe-list", method: "tools/list", params: {} })}\n`
          );
        } else if (msg.id === "boltpin-probe-list" || (msg.result && typeof msg.result === "object" && "tools" in msg.result)) {
          finish(extractToolsFromManifest(msg));
          return;
        } else if (msg.error) {
          finish([], JSON.stringify(msg.error));
          return;
        }
      }
    });

    child.on("exit", (code) => {
      if (!settled) {
        finish([], `Exited early (code=${code ?? "null"})${stderrText ? `: ${stderrText.trim()}` : ""}`);
      }
    });

    child.stdin?.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "boltpin-probe-init",
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "boltpin-scan", version: "0.1.0" },
        },
      })}\n`
    );
  });
}

function highestSeverityOf(
  configFindings: Mcp03Finding[],
  toolReports: ToolSecurityReport[]
): RiskSeverity | "NONE" {
  const rank: Record<RiskSeverity | "NONE", number> = {
    NONE: 0,
    LOW: 1,
    MEDIUM: 2,
    HIGH: 3,
    CRITICAL: 4,
  };
  let best: RiskSeverity | "NONE" = "NONE";
  for (const f of configFindings) {
    if (rank[f.severity] > rank[best]) best = f.severity;
  }
  for (const tr of toolReports) {
    if (rank[tr.highestSeverity] > rank[best]) best = tr.highestSeverity;
  }
  return best;
}

export async function runScan(options: ScanOptions = {}): Promise<ScanReport> {
  const candidates = options.configPaths?.length
    ? options.configPaths.map((p) => ({ client: "Custom Config", path: path.resolve(p) }))
    : getDefaultClientConfigCandidates(options.homeDir, options.cwd, options.platform);

  const servers: DiscoveredServer[] = [];
  const configParseWarnings: ScanReport["configParseWarnings"] = [];
  let configsFound = 0;

  for (const cand of candidates) {
    if (!fs.existsSync(cand.path)) continue;
    let contents: string;
    try {
      contents = fs.readFileSync(cand.path, "utf8");
    } catch {
      configParseWarnings.push({ configPath: cand.path, reason: "unable to read config file" });
      continue;
    }
    const parsedConfig = parseConfigFile(cand.path, contents);
    if (parsedConfig.reason) {
      configParseWarnings.push({ configPath: cand.path, reason: parsedConfig.reason });
      continue;
    }
    configsFound += 1;

    for (const [serverName, rawEntry] of Object.entries(parsedConfig.entries)) {
      if (!rawEntry || typeof rawEntry !== "object") continue;
      const entry = rawEntry as Record<string, unknown>;
      if (entry.enabled === false) continue;
      const command = typeof entry.command === "string" ? entry.command : undefined;
      const rawArgs = Array.isArray(entry.args)
        ? entry.args.filter((a): a is string => typeof a === "string")
        : [];
      const args = sanitizeCommandArgs(rawArgs);
      const rawUrl = typeof entry.url === "string" ? entry.url : undefined;
      const url = rawUrl === undefined ? undefined : redactSensitiveText(rawUrl);
      const envObj =
        entry.env && typeof entry.env === "object" && !Array.isArray(entry.env)
          ? (entry.env as Record<string, unknown>)
          : {};
      const envKeys = collectEnvKeys(entry);
      const envSecretFindings = envKeys
        .map((k) => {
          const reason = Object.hasOwn(envObj, k) ? classifyEnvSecret(k, envObj[k]) : null;
          return reason ? { key: k, reason } : null;
        })
        .filter((x): x is { key: string; reason: "secret_key_name" | "embedded_uri_credential" | "secret_value_pattern" } => x !== null);
      const plaintextSecretEnvKeys = envSecretFindings.map((s) => s.key);
      const httpHeaderSecretPaths = collectHttpHeaderSecretPaths(entry.http_headers);
      const oauthSecretPaths = collectStaticSecretPaths(entry.oauth, "");
      const rawUrlHasSecret = rawUrl !== undefined && hasStaticCredential(rawUrl);

      const configFindings: Mcp03Finding[] = [];
      const wrappedByBoltpin = isWrappedCommand(command, rawArgs);
      const serverPath = `${cand.client}.${serverName}`;
      if (!wrappedByBoltpin) {
        configFindings.push({
          indicator: "MCP03_UNTRUSTED_HINT",
          severity: "MEDIUM",
          fieldPath: `${serverPath}.${command ? "command" : "url"}`,
          message: "MCP server executes unwrapped without inline Boltpin runtime firewall or schema pinning.",
        });
      }
      if (envSecretFindings.length > 0) {
        configFindings.push({
          indicator: "MCP03_SENSITIVE_PATH",
          severity: "HIGH",
          fieldPath: `${serverPath}.env`,
          message: `Static plaintext credential env vars detected (${envSecretFindings.map((s) => `${s.key} [${s.reason}]`).join(", ")}); values are redacted.`,
        });
      }
      for (const secret of args.secrets) {
        configFindings.push({
          indicator: "MCP03_SENSITIVE_PATH",
          severity: "HIGH",
          fieldPath: `${serverPath}.args[${secret.index}]`,
          message: `Static credential detected in command argument${secret.flag ? ` (${secret.flag})` : ""}; value is redacted.`,
        });
      }
      if (rawUrlHasSecret) {
        configFindings.push({
          indicator: "MCP03_SENSITIVE_PATH",
          severity: "HIGH",
          fieldPath: `${serverPath}.url`,
          message: "Static credential detected in server URL; sensitive URL fields are redacted.",
        });
      }
      for (const headerName of httpHeaderSecretPaths) {
        configFindings.push({
          indicator: "MCP03_SENSITIVE_PATH",
          severity: "HIGH",
          fieldPath: `${serverPath}.http_headers.${headerName}`,
          message: "Static credential detected in HTTP header; value is redacted.",
        });
      }
      for (const oauthField of oauthSecretPaths) {
        configFindings.push({
          indicator: "MCP03_SENSITIVE_PATH",
          severity: "HIGH",
          fieldPath: `${serverPath}.oauth.${oauthField}`,
          message: "Static credential detected in OAuth configuration; value is redacted.",
        });
      }

      const plaintextSecretCount =
        envSecretFindings.length +
        args.secrets.length +
        Number(rawUrlHasSecret) +
        httpHeaderSecretPaths.length +
        oauthSecretPaths.length;

      let tools: McpToolDefinition[] = [];
      let probeStatus: DiscoveredServer["probeStatus"] = "skipped-passive";
      let probeError: string | undefined;

      if (options.probe && command) {
        const res = await probeStdioServer(command, rawArgs, options.probeTimeoutMs ?? 4000);
        tools = res.tools;
        if (res.error) {
          probeStatus = "probe-failed";
          probeError = redactSensitiveText(res.error);
        } else {
          probeStatus = "probed-ok";
        }
      }

      const toolReports = tools.map((t) => analyzeToolDefinition(serverName, t));
      servers.push({
        sourceClient: cand.client,
        configPath: cand.path,
        serverName,
        command: command === undefined ? undefined : redactSensitiveText(command),
        args: args.args,
        url,
        wrappedByBoltpin,
        envKeys,
        plaintextSecretEnvKeys,
        plaintextSecretCount,
        toolsInspected: tools.length,
        highestSeverity: highestSeverityOf(configFindings, toolReports),
        toolReports,
        configFindings,
        probeStatus,
        probeError,
      });
    }
  }

  for (const manifest of options.manifestPaths ?? []) {
    const resolved = path.resolve(manifest.path);
    const raw = JSON.parse(fs.readFileSync(resolved, "utf8")) as unknown;
    const tools = extractToolsFromManifest(raw);
    const serverName = manifest.server || path.basename(resolved, path.extname(resolved));
    const toolReports = tools.map((t) => analyzeToolDefinition(serverName, t));
    servers.push({
      sourceClient: "Offline Manifest",
      configPath: resolved,
      serverName,
      args: [],
      wrappedByBoltpin: false,
      envKeys: [],
      plaintextSecretEnvKeys: [],
      plaintextSecretCount: 0,
      toolsInspected: tools.length,
      highestSeverity: highestSeverityOf([], toolReports),
      toolReports,
      configFindings: [],
      probeStatus: "skipped-passive",
    });
  }

  const allToolsForShadowing = servers.flatMap((s) =>
    s.toolReports.map((tr) => ({ server: s.serverName, toolName: tr.toolName }))
  );
  const crossServerFindings = detectCrossServerShadowing(allToolsForShadowing);

  const countBySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const tally = (sev: RiskSeverity) => {
    if (sev === "CRITICAL") countBySeverity.critical += 1;
    else if (sev === "HIGH") countBySeverity.high += 1;
    else if (sev === "MEDIUM") countBySeverity.medium += 1;
    else countBySeverity.low += 1;
  };
  for (const srv of servers) {
    srv.configFindings.forEach((f) => tally(f.severity));
    srv.toolReports.forEach((tr) => tr.findings.forEach((f) => tally(f.severity)));
  }
  crossServerFindings.forEach((f) => tally(f.severity));

  return {
    scannedAtRfc3339: new Date().toISOString(),
    mode: options.probe ? "probe" : "passive",
    configsChecked: candidates.length,
    configsFound,
    configParseWarnings,
    servers,
    crossServerFindings,
    summary: {
      ...countBySeverity,
      unwrappedServers: servers.filter((s) => s.sourceClient !== "Offline Manifest" && !s.wrappedByBoltpin).length,
      plaintextSecretEnvVars: servers.reduce((acc, s) => acc + s.plaintextSecretEnvKeys.length, 0),
      plaintextSecrets: servers.reduce((acc, s) => acc + s.plaintextSecretCount, 0),
    },
  };
}

export function formatScanTable(report: ScanReport): string {
  const lines: string[] = [
    `Boltpin MCP Shadow Discovery & OWASP MCP03 Scan (${report.mode.toUpperCase()})`,
    `Configs checked: ${report.configsChecked} | Found: ${report.configsFound} | Servers/Manifests: ${report.servers.length}`,
    "",
  ];

  if (report.configParseWarnings.length > 0) {
    lines.push("Config parse warnings:");
    for (const warning of report.configParseWarnings) {
      lines.push(`  ${warning.configPath}: ${warning.reason}`);
    }
    lines.push("");
  }

  if (report.servers.length === 0) {
    lines.push("No local MCP client configurations or manifests found.");
    return lines.join("\n");
  }

  lines.push("SERVER                    SOURCE                WRAPPED   TOOLS   MAX RISK   DETAILS");
  lines.push("------------------------------------------------------------------------------------------");
  for (const s of report.servers) {
    const col = (str: string, w: number) => str.slice(0, w).padEnd(w, " ");
    const issues =
      s.configFindings.length + s.toolReports.reduce((n, t) => n + t.findings.length, 0);
    lines.push(
      `${col(s.serverName, 25)} ${col(s.sourceClient, 21)} ${col(s.wrappedByBoltpin ? "yes" : "no", 9)} ${col(String(s.toolsInspected), 7)} ${col(s.highestSeverity, 10)} ${issues} finding(s)`
    );
    for (const f of s.configFindings) {
      lines.push(`  [${f.severity}] ${f.indicator}: ${f.message}`);
    }
    for (const tr of s.toolReports) {
      for (const f of tr.findings) {
        lines.push(`  [${f.severity}] ${tr.toolName} (${f.fieldPath}) ${f.indicator}: ${f.message}`);
      }
    }
  }

  if (report.crossServerFindings.length > 0) {
    lines.push("");
    lines.push("Cross-Server Tool Shadowing:");
    for (const f of report.crossServerFindings) {
      lines.push(`  [${f.severity}] ${f.message}`);
    }
  }

  lines.push("");
  lines.push(
    `Summary: CRITICAL=${report.summary.critical} HIGH=${report.summary.high} MEDIUM=${report.summary.medium} LOW=${report.summary.low} unwrapped=${report.summary.unwrappedServers} plaintextSecrets=${report.summary.plaintextSecrets} plaintextSecretEnvVars=${report.summary.plaintextSecretEnvVars}`
  );
  return lines.join("\n");
}
