# Boltpin CLI

Check Model Context Protocol tool definitions before an agent uses them. The CLI runs locally with zero runtime dependencies.



Use Node.js 22 or 24 and pnpm 9.15.4 from the repository root. This workflow builds from source and needs no npm account, MCP server, database or cloud keys.

```sh
pnpm --filter boltpin install --frozen-lockfile --ignore-scripts
pnpm --filter boltpin build
node packages/mcp-guard/dist/cli.js demo
```

The demo starts a temporary greeting tool, learns its definition, accepts the original and blocks a changed description. It deletes the temporary files on exit. The [Boltpin Labs browser example](https://labs.boltpin.tech/) shows how the fingerprints compare.

With a locally installed package, run `boltpin demo`. When working from source, substitute `node packages/mcp-guard/dist/cli.js` for `boltpin` in the examples below.

## Configure an MCP client

Set the command to your Node.js executable. Replace the example paths and server name. Approve your pins before enabling enforcement.

```json
{
  "mcpServers": {
    "example": {
      "command": "node",
      "args": ["/path/to/dist/cli.js", "--mode", "enforce", "--server", "example", "--pins", "/path/to/boltpin-pins.json", "--", "node", "/path/to/server.js"]
    }
  }
}
```

To create pins for a trusted server, capture a reviewed session in a private working directory. Audit files and captured definitions may contain sensitive data. Review the generated files before use. A later run with `learn --diff` compares proposed changes without overwriting the pins.

```sh
boltpin --mode observe --server example --audit-log ./audit.jsonl --capture-tools ./tools.json -- node /path/to/server.js
boltpin learn --input ./audit.jsonl --tools ./tools.json --server example --out-dir ./review
```

## Default guardrails
- **`deny_destructive_ddl`** — Blocks `DROP`, `TRUNCATE`, `ALTER`, `GRANT`, `REVOKE`, multi-statement writes, and unqualified `DELETE` queries while allowing read-only `SELECT`s.
- **`deny_path_traversal`** — Blocks `..` traversal (`%2e%2e`), null bytes, sensitive paths (`/etc/passwd`, `~/.ssh`, `.env`), and paths outside `--allow-root`.
- **`deny_ssrf_metadata`** — Blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), loopback, and private RFC1918 IP ranges.
- **`deny_schema_rug_pull` / `deny_unpinned_tool`** — Blocks mid-session schema tampering on `tools/list` and unpinned `tools/call` execution when `--pins` is loaded.
- **OWASP MCP03 & `SKILL.md` Analyzer (`scan`, `learn`, `tools/list`)** — Detects prompt overrides, sensitive path references, exfiltration verb/destination pairs, hidden Unicode (`U+200B..U+202E`, Tag blocks), comment smuggling, untrusted `readOnlyHint`, and cross-server tool shadowing.
- **Response-Path Firewall (`--response-mode redact|block|annotate`)** — Scrubs AWS/GCP/Stripe/PEM secrets, indirect prompt injections, and hidden Unicode in JSON-RPC responses (`result`, `error`, and server `notifications/message`) and enforces a fail-closed `256 KiB` ceiling (`--max-response-bytes 262144`) while preserving W3C `traceparent` audit correlation. Single responses and JSON-RPC batch arrays are inspected element-by-element.

## Enforcement boundary (important)

This package runs **two engines**:

- **Standalone zero-dependency CLI (default):** deterministic token/clause analysis for SQL (`DROP`/`TRUNCATE`/`ALTER`/`GRANT`/`CALL`, writable CTEs, `EXPLAIN ANALYZE <write>`, `SELECT ... INTO`, `DO`, `COPY`, unqualified `DELETE`/`UPDATE`, MySQL `/*! ... */` executable comments), plus normalized path/SSRF checks. It is intentionally **not** a full SQL AST parser and does **not** perform DNS resolution or redirect-aware SSRF enforcement.
- **Rust `extmcp-runtime` (`--runtime-url`, or `BOLTPIN_MCP_GUARD_RUNTIME_URL`):** full `sqlparser` AST evaluation and DNS-pinned, redirect-aware SSRF policy. Delegate whenever you need dialect-complete SQL or rebinding-resistant egress control.

The runtime URL is **never** auto-derived from a generic `BOLTPIN_ADMIN_API_URL`; delegation only happens when `--runtime-url`/the dedicated guard env var is explicitly set.

## Pinning model & trust

- Pins are verified on **`tools/list`** and enforced on subsequent **`tools/call`** membership. Schema hashes are only re-verified when the client re-lists tools; a client that caches `tools/list` and a server that mutates a schema mid-session is outside the list-time check (use `--runtime-url` for the full call-time policy path).
- Pins are unsigned local JSON and `learn` is **TOFU** (trust-on-first-use). Generate pins from a trusted build/commit, review the diff, and commit `boltpin-pins.json`; do not learn from a session that may already be compromised.

[Public source](https://github.com/boltpin-security/boltpin-cli) · [Report an issue](https://github.com/boltpin-security/boltpin-cli/issues) · [Boltpin Labs](https://labs.boltpin.tech/)

## Verification
```bash
pnpm --filter boltpin test
pnpm --filter boltpin build
cd packages/mcp-guard
npm pack --dry-run
```
