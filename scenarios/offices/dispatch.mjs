// Deliver a fresh signed batch to the three local desks in the selected institution.
import assert from 'node:assert/strict';
import {generateKeyPairSync, verify} from 'node:crypto';
import {copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import {hash, receive} from './evidence.mjs';

const [code, output, round, profile = "windows-amd64"] = process.argv.slice(2);
assert.match(code, /^[A-Z][0-9]{2}$/);
assert.match(round, /^[12]$/);
const n = Number(round);
const read = path => JSON.parse(readFileSync(path));
const write = (path, data) => writeFileSync(path, JSON.stringify(data, null, 2), {flag:'wx'});
const here = import.meta.dirname;
const scenario = resolve(here, '..', code);
const base = resolve(here, '..', '..', 'environments');
const out = resolve(output);
const root = join(out, 'native', code);
const home = join(out, 'offices');
const {roles, publicFiles} = read(join(scenario, 'offices.json'));
const names = Object.keys(roles);
assert.equal(names.length, 3);
const unit = join(base, 'institutions', code);
const source = receive(root, n, read(join(unit, 'flow.json')), read(join(unit, 'services', 'graph.json')), profile);
if (n === 2) {
  const prior = read(join(out, 'work-1.json')).source;
  assert.notEqual(prior.mail, source.mail);
  assert.equal(prior.inputs['role-identities.json'], source.inputs['role-identities.json']);
}
const {dispatch} = await import(pathToFileURL(join(scenario, 'workflow.mjs')).href);

// Enrol the public parts before any desk produces a message.
// One-time signing material goes to its own process over stdin only.
const signers = new Map();
const registration = {};
for (const role of names) {
  assert.match(role, /^[a-z]+$/);
  assert.match(roles[role], /^n[0-9]+$/);
  const pair = generateKeyPairSync('ed25519');
  signers.set(role, pair.privateKey);
  registration[role] = pair.publicKey.export({type: 'spki', format: 'pem'});
}
const rosterFile = join(out, 'enrollment-' + n + '.json');
write(rosterFile, registration);
const pins = Object.freeze(read(rosterFile));
const actual = {};
let cursor = 0;
let upstream;
function send(role, request, attr) {
  assert.equal(role, names[cursor]);
  const parent = names[cursor - 1] ?? null;
  assert.equal(Boolean(parent), Boolean(attr));
  const dir = join(home, role);
  mkdirSync(dir, {recursive:true});
  for (const src of [join(here, 'office.mjs'), join(scenario, role + '.mjs')]) {
    const local = join(dir, src === join(here, 'office.mjs') ? 'office.mjs' : role + '.mjs');
    if (!existsSync(local)) copyFileSync(src, local, 1);
    assert.equal(hash(readFileSync(src)), hash(readFileSync(local)));
  }
  const config = join(dir, 'post.json');
  if (!existsSync(config)) write(config, {role, parent});
  assert.deepEqual(read(config), {role, parent});
  if (parent) writeFileSync(join(dir, 'upstream.pem'), pins[parent]);

  const context = 'window';
  const requestId = hash(Buffer.from(JSON.stringify({
    context, stage:n, role, attr, request, parent:upstream?.body
  })));
  const payload = {
    oneTime:signers.get(role).export({type:'pkcs8',format:'pem'}),
    n, mail:source.mail, context, requestId, request, signed:upstream, attr
  };
  const result = spawnSync(process.execPath, [
    '--disable-warning=ExperimentalWarning', '--permission',
    '--allow-fs-read=' + dir, '--allow-fs-write=' + dir, 'office.mjs'
  ], {
    cwd:dir, input:JSON.stringify(payload), encoding:'utf8', timeout:12000,
    windowsHide:true, env:{SystemRoot:process.env.SystemRoot}
  });
  signers.delete(role);
  assert.equal(result.status, 0, 'Desk process failed: ' + role);
  const ticket = JSON.parse(result.stdout);
  const body = Buffer.from(ticket.body,'base64');
  const signature = Buffer.from(ticket.signature,'base64');
  assert.equal(ticket.key, pins[role]);
  for (const id of names) assert.equal(verify(null, body, pins[id], signature), id === role);
  const rec = JSON.parse(body);
  assert.equal(rec.n, n);
  assert.equal(rec.mail, source.mail);
  assert.equal(rec.context, context);
  assert.equal(rec.role, role);
  assert.equal(rec.requestId, requestId);
  assert.equal(rec.pid, result.pid);
  assert.equal(rec.code, hash(readFileSync(join(dir, role + '.mjs'))));
  writeFileSync(join(dir, 'public.pem'), ticket.key);
  actual[role] = {ticket, rec};
  upstream = ticket;
  cursor++;
  return rec.result;
}
dispatch({source, send, n, home});
assert.equal(cursor, names.length);
assert.equal(signers.size, 0);

const paths = {};
for (const [index, role] of names.entries()) {
  const files = ['office.mjs', role + '.mjs', 'post.json', 'public.pem'];
  if (index) files.push('upstream.pem');
  for (const file of publicFiles[role] || []) {
    assert.match(file, /^[a-z]+\.pem$/);
    files.push(file);
  }
  for (const file of files) {
    const tree = file.endsWith('.mjs') ? 'repos' : 'nodes';
    const relative = [tree, roles[role], 'local', role, file].join('/');
    const origin = join(home, role, file);
    const copy = join(out, 'front-' + n, 'collection', relative);
    mkdirSync(dirname(copy), {recursive:true});
    copyFileSync(origin, copy, 1);
    paths[relative] = hash(readFileSync(copy));
    assert.equal(paths[relative], hash(readFileSync(origin)));
  }
}
write(join(out, 'work-' + n + '.json'), {source, actual, paths});
