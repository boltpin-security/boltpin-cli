// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";

/** Characters that change cmd.exe control flow even inside double quotes. */
const CMD_METACHARACTERS = /["&|<>^%\r\n\0]/;

/** Quoted JS entrypoint literals inside npm/pnpm/yarn `.cmd` shims. */
const SHIM_SCRIPT_LITERAL = /"([^"]+\.(?:js|cjs|mjs))"/gi;

/**
 * Fail closed rather than attempt to quote for `cmd.exe`. `cmd.exe` does not treat
 * `\"` as an escape, so backslash-escaping a quote lets an argument break out of its
 * quotes and execute an injected command. Args that reach `cmd.exe` therefore must
 * never contain shell metacharacters; Node-shim and native targets bypass the shell.
 */
export function quoteWinCmdArg(arg: string): string {
  if (CMD_METACHARACTERS.test(arg)) {
    throw new Error(
      `Refusing to pass cmd.exe shell metacharacter in upstream MCP argument ${JSON.stringify(arg)}; ` +
        "use a native executable or Node-based shim instead of a .cmd/.bat fallback."
    );
  }
  return `"${arg}"`;
}

/**
 * Resolve a bare command (e.g., `npx`, `uvx`, `python`) against `PATH` + `PATHEXT` on Windows.
 * Passing an exact resolved `.cmd`/`.bat` path prevents `cmd.exe`'s `%~dp0` bug when bare
 * command names are double-quoted, and lets `.exe`/`.com` targets bypass `cmd.exe` completely.
 */
export function resolveWindowsCommand(
  command: string,
  envPath: string | undefined = process.env.PATH,
  pathExt: string | undefined = process.env.PATHEXT
): string {
  if (command.includes("\\") || command.includes("/")) {
    return path.resolve(command);
  }
  const exts = (pathExt || ".COM;.EXE;.BAT;.CMD")
    .split(";")
    .map((e) => e.trim())
    .filter(Boolean);
  const hasExt = /\.[A-Za-z0-9]+$/.test(command);
  const dirs = (envPath || "").split(path.delimiter).filter(Boolean);

  for (const dir of dirs) {
    const candidates = hasExt ? [command] : exts.map((ext) => `${command}${ext}`);
    for (const candidate of candidates) {
      const fullPath = path.join(dir, candidate);
      try {
        if (fs.statSync(fullPath).isFile()) {
          return fullPath;
        }
      } catch {
        // Continue searching PATH
      }
    }
  }
  return command;
}

/**
 * Resolve a `.cmd`/`.bat` package-manager shim (npx, npm, pnpm, yarn, corepack, ...) to
 * the Node JS entrypoint it ultimately launches, so args never touch `cmd.exe`.
 * Returns `null` when no existing script literal can be resolved (caller must fall back
 * to the strictly metacharacter-validated `cmd.exe` path).
 */
export function resolveWindowsShimScript(
  resolvedCommand: string
): { interpreter: string; script: string } | null {
  const lower = resolvedCommand.toLowerCase();
  if (!lower.endsWith(".cmd") && !lower.endsWith(".bat")) {
    return null;
  }
  let contents: string;
  try {
    contents = fs.readFileSync(resolvedCommand, "utf8");
  } catch {
    return null;
  }

  const dir = path.dirname(resolvedCommand);
  const candidates: string[] = [];
  for (const match of contents.matchAll(SHIM_SCRIPT_LITERAL)) {
    const raw = match[1];
    if (!raw) continue;
    // `SET "NAME=%~dp0\...\cli.js"` captures the assignment prefix too; keep the value.
    const literal = raw.includes("=") ? raw.slice(raw.lastIndexOf("=") + 1) : raw;
    const expanded = literal
      .replace(/%~dp0\\?/gi, `${dir}${path.sep}`)
      .replace(/%dp0%\\?/gi, `${dir}${path.sep}`);
    if (!/\.(?:js|cjs|mjs)$/i.test(expanded)) continue;
    candidates.push(path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(dir, expanded));
  }

  // The executed entrypoint is normally the last quoted JS literal in the shim.
  for (let i = candidates.length - 1; i >= 0; i -= 1) {
    const script = candidates[i]!;
    try {
      if (fs.statSync(script).isFile()) {
        return { interpreter: process.execPath, script };
      }
    } catch {
      // Keep searching earlier literals
    }
  }
  return null;
}

/**
 * Safely spawn an upstream MCP stdio process across Windows/macOS/Linux without
 * enabling unsanitized `shell: true` command injection.
 */
export function spawnMcpProcess(command: string, args: string[]): ChildProcess {
  if (/[\r\n\0]/.test(command)) {
    throw new Error("Upstream MCP command contains invalid control characters");
  }
  for (const arg of args) {
    if (arg.includes("\0")) {
      throw new Error("Upstream MCP command arguments cannot contain NUL bytes");
    }
  }

  if (process.platform === "win32") {
    const resolved = resolveWindowsCommand(command);
    const lower = resolved.toLowerCase();
    const isNativeExecutable =
      lower === "node" ||
      lower === "node.exe" ||
      resolved === process.execPath ||
      lower.endsWith(".exe") ||
      lower.endsWith(".com");

    if (isNativeExecutable) {
      return spawn(resolved, args, {
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
      });
    }

    // Bypass cmd.exe for Node-based package-manager shims entirely.
    const shim = resolveWindowsShimScript(resolved);
    if (shim) {
      return spawn(shim.interpreter, [shim.script, ...args], {
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
      });
    }

    // Bare unresolved command names must stay unquoted for cmd.exe `%~dp0` batch resolution;
    // resolved `.cmd`/`.bat` full paths are safe to quote normally.
    const cmdToken = /^[A-Za-z0-9._-]+$/.test(resolved) ? resolved : quoteWinCmdArg(resolved);
    return spawn(
      process.env.ComSpec || "cmd.exe",
      ["/d", "/s", "/c", `"${[cmdToken, ...args.map(quoteWinCmdArg)].join(" ")}"`],
      {
        stdio: ["pipe", "pipe", "pipe"],
        shell: false,
        windowsVerbatimArguments: true,
      }
    );
  }

  return spawn(command, args, {
    stdio: ["pipe", "pipe", "pipe"],
    shell: false,
  });
}

export const DEFAULT_MAX_LINE_BYTES = 8 * 1024 * 1024;

/**
 * Lossless UTF-8 NDJSON line buffered accumulator that handles arbitrary chunk
 * boundaries and partial multibyte characters without corrupting passthrough data.
 * A bounded maximum line size prevents a malicious upstream from OOMing the proxy
 * with a single unbounded frame.
 */
export class Utf8LineBuffer {
  private readonly decoder = new StringDecoder("utf8");
  private remainder = "";

  constructor(private readonly maxLineBytes: number = DEFAULT_MAX_LINE_BYTES) {}

  push(chunk: Buffer | string): string[] {
    const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    const combined = this.remainder + text;
    const lines: string[] = [];
    let start = 0;

    for (let i = 0; i < combined.length; i += 1) {
      if (combined.charCodeAt(i) === 0x0a) {
        const raw = combined.slice(start, i);
        lines.push(raw.endsWith("\r") ? raw.slice(0, -1) : raw);
        start = i + 1;
      }
    }

    this.remainder = combined.slice(start);
    if (this.remainder.length > this.maxLineBytes) {
      throw new Error(
        `MCP line exceeded maximum buffered size of ${this.maxLineBytes} bytes; failing closed.`
      );
    }
    return lines;
  }

  flush(): string[] {
    const tail = this.remainder + this.decoder.end();
    this.remainder = "";
    const trimmed = tail.endsWith("\r") ? tail.slice(0, -1) : tail;
    return trimmed.length > 0 ? [trimmed] : [];
  }
}
