// Run against the tarball a consumer would receive. No registry or lifecycle hooks.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, renameSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkg = fileURLToPath(new URL('..', import.meta.url));
const { version } = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8'));
const cwd = mkdtempSync(join(tmpdir(), 'boltpin consumer '));
const options = { cwd, encoding: 'utf8', timeout: 60000, windowsHide: true };
// npm.cmd on Windows needs a shell. Commands and arguments below are all literals.
function npm(args, dir) {
  const win = process.platform === 'win32';
  return execFileSync(win ? 'cmd.exe' : 'npm', win ? ['/d', '/c', 'npm', ...args] : args,
    { ...options, timeout: 120000, cwd: dir, env: { ...process.env, npm_config_pack_destination: cwd } });
}
try {
  const [archive] = JSON.parse(npm(['pack', '--ignore-scripts', '--offline', '--json'], pkg));
  assert.equal(archive.name, 'boltpin');
  assert.equal(archive.version, version);
  const paths = archive.files.map(file => file.path);
  for (const file of ['README.md', 'LICENSE', 'dist/index.js', 'dist/cli.js', 'scripts/demo.mjs'])
    assert(paths.includes(file), 'Missing ' + file);
  for (const path of paths)
    assert(/^(?:LICENSE|README\.md|package\.json|scripts\/demo\.mjs|dist\/[\w-]+(?:\.d\.ts|\.js)(?:\.map)?)$/.test(path), 'Unexpected file ' + path);
  renameSync(join(cwd, archive.filename), join(cwd, 'consumer.tgz'));
  npm(['install', '--offline', '--no-fund', '--no-audit', '--ignore-scripts', './consumer.tgz'], cwd);
  const run = (...args) => execFileSync(process.execPath, args, options);
  run('--input-type=module', '-e', "import * as api from 'boltpin'; if (!Object.keys(api).length) process.exit(1)");
  const cli = 'node_modules/boltpin/dist/cli.js';
  for (const bin of ['boltpin', 'mcp-guard']) {
    const path = join(cwd, 'node_modules', '.bin', bin);
    if (process.platform === 'win32') assert(existsSync(path + '.cmd'));
    else assert.equal(execFileSync(path, ['--version'], options).trim(), version);
  }
  assert.equal(run(cli, '--version').trim(), version);
  assert.equal(spawnSync(process.execPath, [cli, 'demo', '--invalid'], options).status, 2);
  const demo = run(cli, 'demo');
  assert.match(demo, /Blocked the changed definition/);
  console.log(demo + archive.integrity);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
