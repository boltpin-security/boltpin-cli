# Boltpin

Boltpin is a local command-line tool for teams using the Model Context Protocol (MCP). Record the tool definitions you approve and compare them with later listings before agents use those tools.

[Boltpin](https://boltpin.tech/) · [Interactive demo](https://labs.boltpin.tech/) · [CLI reference](packages/mcp-guard/README.md) · [Apache 2.0](LICENSE)

## Try the published CLI

With Node.js 22 or 24 and npm installed, run the [0.1.0 release](https://www.npmjs.com/package/boltpin/v/0.1.0) without a global install.

```sh
npx --yes boltpin@0.1.0 demo
```

The first run downloads the CLI from npm. The demo itself runs locally. It records a greeting tool, accepts the unchanged definition and blocks a changed description. No credentials or external MCP server are needed.

## Build from source

Use Node.js 22 or 24 and pnpm 9.15.4. From this repository's root, run the following commands.

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm build
node packages/mcp-guard/dist/cli.js demo
```

The source build runs the same demo in a temporary directory.

## What a pin tells you

A pin identifies the advertised tool definition, including its description and input schema. Refresh cached tool lists after updates. A matching pin cannot tell you whether the server implementation changed. Run only trusted servers and limit their permissions.

## Verify a build

Run `pnpm typecheck` and `pnpm test`. The tests check the public API, build a release tarball, install it offline in an isolated consumer and run the demo through the installed CLI.

## Support

Use [issues](https://github.com/boltpin-security/boltpin-cli/issues) for reproducible bugs with fictional sample data. Report security concerns [privately](https://github.com/boltpin-security/.github/blob/main/SECURITY.md). Never share secrets or raw configuration files.
