#!/usr/bin/env node
// Copyright 2026 Boltpin Security — Licensed under Apache-2.0
import { createRequire } from "node:module";
import type { GuardMode } from "./guardrails.js";
import { runLearn } from "./learn.js";
import { runStdioMcpProxy } from "./proxy.js";
import type { ResponseActionMode } from "./response-guard.js";
import { formatScanTable, runScan, type ScanOptions } from "./scan.js";

function printHelp(): void {
  process.stderr.write(`Boltpin (Zero-DB Inline MCP Runtime Firewall & Tool Pinning CLI)

Usage:
  boltpin [proxy-options] -- <mcp-server-command> [args...]
  boltpin demo               Run the offline tool pinning example
  boltpin scan [scan-options]
  boltpin learn [learn-options]

Proxy Options:
  --mode <enforce|observe>   Enforcement mode (default: enforce)
  --allow-root <dir>         Restrict filesystem path arguments under <dir>
  --pins <boltpin-pins.json> Enforce RFC 8785 SHA-256 tool schema pins on tools/list & tools/call
  --server <name>            Server key prefix matching <server>/<tool> in lockfile
  --capture-tools <path>     Capture upstream tools/list schemas to JSON for 'boltpin learn'
  --response-mode <mode>     Response firewall mode: block|redact|annotate (default: redact)
  --max-response-bytes <n>   Fail-closed max tools/call response size in bytes (default: 262144)
  --runtime-url <url>        Delegate checks to live Rust extmcp-runtime (e.g. http://127.0.0.1:8787)
  --admin-token <token>      Bearer token for extmcp-runtime (or set BOLTPIN_ADMIN_TOKEN)
  --audit-log <path>         Append JSONL audit decisions to <path>
  --quiet                    Suppress stderr telemetry logs
  -v, --version              Show the installed package version
  -h, --help                 Show this help message

Scan Options (passive discovery by default):
  --config <path>            Explicit MCP JSON config to inspect (repeatable)
  --manifest <path>          Offline tools/list JSON manifest to analyze for OWASP MCP03 (repeatable)
  --probe                    Opt-in: spawn discovered stdio servers to inspect live tools/list
  --probe-timeout <ms>       Probe timeout per server in ms (default: 4000)
  --json                     Output machine-readable report with config secrets redacted
  --fail-on <severity>       Exit non-zero if finding severity >= CRITICAL|HIGH|MEDIUM|LOW

Learn Options (synthesizes boltpin-pins.json + Cedar v4 policy.cedar):
  --input <audit.jsonl>      Audit log produced by '--mode observe --audit-log ...'
  --tools <tools.json>       Captured tools/list JSON manifest from '--capture-tools'
  --server <name>            Target server name in lockfile & Cedar resources (default: local-mcp)
  --out-dir <dir>            Output directory for boltpin-pins.json & policy.cedar (default: .)
  --allow-root <dir>         Confine learned filesystem Cedar policy rules to <dir>
  --allow-risky              Include tools with High/Critical OWASP MCP03 findings (default: omit)
  --diff                     Diff synthesized pins & policy against existing files without overwriting

Examples:
  boltpin demo
  boltpin learn --input audit.jsonl --tools tools.json --out-dir ./boltpin
`);
}

function requireValue(argv: string[], index: number, flag: string): string {
  const value = argv[index];
  if (value === undefined || value === "") {
    process.stderr.write(`Missing value for ${flag}.\n`);
    process.exit(2);
  }
  return value;
}

function parseProxyArgs(argv: string[]) {
  let mode: GuardMode = "enforce";
  let allowRoot: string | undefined;
  let pinsPath: string | undefined;
  let targetServer: string | undefined;
  let captureToolsPath: string | undefined;
  let responseMode: ResponseActionMode = "redact";
  let maxResponseBytes: number | undefined;
  let runtimeUrl: string | undefined = process.env.BOLTPIN_MCP_GUARD_RUNTIME_URL || undefined;
  let adminToken: string | undefined = process.env.BOLTPIN_ADMIN_TOKEN || undefined;
  let auditLogPath: string | undefined;
  let quiet = false;

  const sepIdx = argv.indexOf("--");
  const flagArgs = sepIdx === -1 ? argv : argv.slice(0, sepIdx);
  const cmdArgs = sepIdx === -1 ? [] : argv.slice(sepIdx + 1);

  for (let i = 0; i < flagArgs.length; i += 1) {
    const arg = flagArgs[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      process.exit(0);
    } else if (arg === "--mode") {
      const val = flagArgs[++i];
      if (val !== "enforce" && val !== "observe") {
        process.stderr.write(`Invalid --mode '${val}'. Expected 'enforce' or 'observe'.\n`);
        process.exit(2);
      }
      mode = val;
    } else if (arg === "--allow-root") {
      allowRoot = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--pins") {
      pinsPath = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--server") {
      targetServer = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--capture-tools") {
      captureToolsPath = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--response-mode") {
      const val = flagArgs[++i];
      if (val !== "block" && val !== "redact" && val !== "annotate") {
        process.stderr.write(
          `Invalid --response-mode '${val}'. Expected 'block', 'redact', or 'annotate'.\n`
        );
        process.exit(2);
      }
      responseMode = val;
    } else if (arg === "--max-response-bytes") {
      const parsed = Number(flagArgs[++i]);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        process.stderr.write("Invalid --max-response-bytes; must be a positive integer.\n");
        process.exit(2);
      }
      maxResponseBytes = Math.floor(parsed);
    } else if (arg === "--runtime-url") {
      runtimeUrl = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--admin-token") {
      adminToken = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--audit-log") {
      auditLogPath = requireValue(flagArgs, ++i, arg);
    } else if (arg === "--quiet") {
      quiet = true;
    } else if (sepIdx === -1 && arg && !arg.startsWith("-")) {
      cmdArgs.push(...flagArgs.slice(i));
      break;
    } else {
      process.stderr.write(`Unknown option: ${arg}\n`);
      process.exit(2);
    }
  }

  if (cmdArgs.length === 0) {
    printHelp();
    process.exit(2);
  }

  return {
    mode,
    allowRoot,
    pinsPath,
    targetServer,
    captureToolsPath,
    responseMode,
    maxResponseBytes,
    runtimeUrl,
    adminToken,
    auditLogPath,
    quiet,
    command: cmdArgs[0]!,
    args: cmdArgs.slice(1),
  };
}

async function handleScan(argv: string[]): Promise<void> {
  const options: ScanOptions = { configPaths: [], manifestPaths: [] };
  let jsonOutput = false;
  let failOn: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      process.exit(0);
    } else if (arg === "--config") {
      options.configPaths!.push(requireValue(argv, ++i, arg));
    } else if (arg === "--manifest") {
      options.manifestPaths!.push({ path: requireValue(argv, ++i, arg) });
    } else if (arg === "--probe") {
      options.probe = true;
    } else if (arg === "--probe-timeout") {
      const raw = requireValue(argv, ++i, arg);
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        process.stderr.write(`Invalid --probe-timeout '${raw}'; must be a positive integer.\n`);
        process.exit(2);
      }
      options.probeTimeoutMs = Math.floor(parsed);
    } else if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--fail-on") {
      const value = requireValue(argv, ++i, arg).toUpperCase();
      if (!["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(value)) {
        process.stderr.write(
          `Invalid --fail-on '${value}'. Expected CRITICAL, HIGH, MEDIUM, or LOW.\n`
        );
        process.exit(2);
      }
      failOn = value;
    } else {
      process.stderr.write(`Unknown scan option: ${arg}\n`);
      process.exit(2);
    }
  }

  if (options.configPaths!.length === 0) delete options.configPaths;
  if (options.manifestPaths!.length === 0) delete options.manifestPaths;

  const report = await runScan(options);
  process.stdout.write(`${jsonOutput ? JSON.stringify(report, null, 2) : formatScanTable(report)}\n`);

  if (failOn) {
    const { critical, high, medium, low } = report.summary;
    const hit =
      (failOn === "CRITICAL" && critical > 0) ||
      (failOn === "HIGH" && critical + high > 0) ||
      (failOn === "MEDIUM" && critical + high + medium > 0) ||
      (failOn === "LOW" && critical + high + medium + low > 0);
    if (hit) {
      process.exit(1);
    }
  }
}

function handleLearn(argv: string[]): void {
  let auditLogPath: string | undefined;
  let toolsManifestPath: string | undefined;
  let targetServer = "local-mcp";
  let outDir = ".";
  let allowRoot: string | undefined;
  let allowRisky = false;
  let diff = false;
  let jsonOutput = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp();
      process.exit(0);
    } else if (arg === "--input") {
      auditLogPath = requireValue(argv, ++i, arg);
    } else if (arg === "--tools") {
      toolsManifestPath = requireValue(argv, ++i, arg);
    } else if (arg === "--server") {
      targetServer = requireValue(argv, ++i, arg);
    } else if (arg === "--out-dir") {
      outDir = requireValue(argv, ++i, arg);
    } else if (arg === "--allow-root") {
      allowRoot = requireValue(argv, ++i, arg);
    } else if (arg === "--allow-risky") {
      allowRisky = true;
    } else if (arg === "--diff") {
      diff = true;
    } else if (arg === "--json") {
      jsonOutput = true;
    } else {
      process.stderr.write(`Unknown learn option: ${arg}\n`);
      process.exit(2);
    }
  }

  if (!auditLogPath && !toolsManifestPath) {
    process.stderr.write("boltpin learn requires --input <audit.jsonl> and/or --tools <tools.json>\n");
    process.exit(2);
  }

  const result = runLearn({
    targetServer,
    auditLogPath,
    toolsManifestPath,
    outDir,
    allowRoot,
    allowRisky,
    diff,
  });

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    for (const rej of result.rejectedTools) {
      process.stderr.write(
        `[boltpin learn] REFUSED AUTO-PIN '${rej.toolName}' (${rej.report.highestSeverity}): ${rej.report.findings.map((f) => `${f.indicator}: ${f.message}`).join("; ")}\n`
      );
    }
    if (diff) {
      process.stdout.write(`Pin diffs (${result.pinDiffs.length}):\n${JSON.stringify(result.pinDiffs, null, 2)}\n`);
      if (result.policyDiff) {
        process.stdout.write(`Policy diff:\n${result.policyDiff}\n`);
      } else {
        process.stdout.write("Policy diff: UNCHANGED\n");
      }
    } else {
      process.stdout.write(
        `[boltpin learn] Pinned ${result.pinnedCount} clean tool(s) -> ${result.pinsPath}\n[boltpin learn] Generated Cedar v4 policy -> ${result.policyPath}\n`
      );
    }
  }

  if (diff && result.hasDrift) {
    process.exit(3);
  }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const subcmd = argv[0];

  if (subcmd === "--version" || subcmd === "-v") {
    if (argv.length !== 1) {
      process.stderr.write("Use --version by itself.\n");
      process.exit(2);
    }
    const { version } = createRequire(import.meta.url)("../package.json") as { version: string };
    process.stdout.write(version + "\n");
    return;
  }
  if (subcmd === "demo") {
    if (argv.length !== 1) {
      process.stderr.write("Use demo by itself.\n");
      process.exit(2);
    }
    await import(new URL("../scripts/demo.mjs", import.meta.url).href);
    return;
  }
  if (subcmd === "scan") {
    await handleScan(argv.slice(1));
    return;
  }
  if (subcmd === "learn") {
    handleLearn(argv.slice(1));
    return;
  }

  const config = parseProxyArgs(argv);
  runStdioMcpProxy(config);
}

main().catch((err) => {
  process.stderr.write(`[boltpin] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
