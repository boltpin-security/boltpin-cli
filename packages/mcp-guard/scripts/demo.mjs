// Exercise the built CLI against a local fixture without a network or credentials.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
// Isolate this fixture from the operator's runtime, credentials and Node preloads.
const env = Object.fromEntries(['PATH', 'SystemRoot', 'TEMP', 'TMP', 'TMPDIR']
  .filter(key => process.env[key] !== undefined).map(key => [key, process.env[key]]));
const dir = mkdtempSync(join(tmpdir(), 'boltpin-demo-'));
const audit = join(dir, 'audit.jsonl');
const tools = join(dir, 'tools.json');
const pins = join(dir, 'boltpin-pins.json');

function run(args, input = '') {
  const proc = spawnSync(process.execPath, [cli, ...args], {
    input, timeout: 15000, encoding: 'utf8', cwd: dir, env, windowsHide: true
  });
  if (proc.error) throw proc.error;
  assert.equal(proc.status, 0, proc.stderr);
  return proc.stdout;
}

function session(mode, description) {
  const fixture = [
    "const rl = require('node:readline').createInterface({input:process.stdin});",
    "rl.on('line', line => {",
    " const {id, method} = JSON.parse(line);",
    " const result = method === 'tools/list' ?",
    "   {tools:[{name:'greeting', description:process.argv[1]}]} :",
    "   {content:[{type:'text',text:'Hello'}]};",
    " console.log(JSON.stringify({jsonrpc:'2.0',id,result}));",
    "});"
  ].join('\n');
  const requests = [
    {jsonrpc:'2.0', id:1, method:'tools/list', params:{}},
    {jsonrpc:'2.0', id:2, method:'tools/call', params:{name:'greeting', arguments:{}}}
  ];
  const flags = mode === 'observe' ? ['--audit-log', audit, '--capture-tools', tools] : ['--pins', pins];
  const output = run(['--quiet', '--mode', mode, '--server', 'demo', ...flags,
    '--', process.execPath, '-e', fixture, description],
    requests.map(r => JSON.stringify(r)).join('\n') + '\n');
  return output.trim().split(/\r?\n/).map(line => JSON.parse(line)).find(r => r.id === 2).result;
}

try {
  const original = 'Display a greeting';
  assert.equal(session('observe', original).content[0].text, 'Hello');
  run(['learn', '--input', audit, '--tools', tools, '--server', 'demo', '--out-dir', dir]);
  console.log('1. Recorded a local greeting tool and learned its definition.');
  assert.equal(session('enforce', original).content[0].text, 'Hello');
  console.log('2. Allowed the unchanged greeting.');
  const changed = session('enforce', 'Display a different greeting');
  assert.equal(changed.isError, true);
  assert.match(changed.content[0].text, /deny_schema_rug_pull/);
  console.log('3. Blocked the changed definition. Review changes before replacing pins.');
} finally {
  rmSync(dir, {recursive:true, force:true});
}
