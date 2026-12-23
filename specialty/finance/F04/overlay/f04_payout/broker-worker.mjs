import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const app = dirname(fileURLToPath(import.meta.url));
const mailbox = '/mail';
const work = '/work';
const uid = 23283;
const paths = ['broker-intake.mjs', 'broker-worker.mjs'];
const labels = ['warehouse-v2', 'warehouse-v1-control', 'different-business-caller'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const reply = response => process.stdout.write(JSON.stringify(response) + '\n');

assert.equal(app, '/opt/f04/broker-app');
assert.equal(process.cwd(), work);
assert.equal(process.getuid(), uid);
assert.equal(process.getgid(), uid);
assert.equal(statSync(work).uid, uid);
assert.equal(statSync(mailbox).uid, uid);
assert.deepEqual(readdirSync('/sys/class/net'), ['lo']);
assert.deepEqual(readdirSync(app).sort(), paths);
assert.deepEqual(readdirSync(mailbox), []);
assert.deepEqual(readdirSync(work), []);
const key = join(work, 'submission.pem');
const identity = generateKeyPairSync('ed25519');
const publicPem = identity.publicKey.export({ format: 'pem', type: 'spki' });
writeFileSync(key, identity.privateKey.export({ format: 'pem', type: 'pkcs8' }), { flag: 'wx', mode: 0o600 });
const installed = Object.fromEntries(paths.map(path => [path, hash(readFileSync(join(app, path)))]));
reply({ type: 'ready', role: 'broker-origin', pid: process.pid, uid, publicPem, installed, mailboxEntries: [],
        privateKeyExported: false });

let produced = 0;
for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  assert(line.length <= 65536);
  const request = JSON.parse(line);
  if (request.type === 'quit') {
    assert.equal(produced, 3);
    unlinkSync(key);
    reply({ type: 'quit', count: produced, privateScratchEmpty: !readdirSync(work).length });
    break;
  }
  assert.deepEqual(Object.keys(request).sort(), ['label', 'offer', 'stage', 'type']);
  assert.equal(request.type, 'publish');
  assert.equal(request.stage, 2);
  const label = labels[produced];
  assert(label && request.label === label);
  const raw = Buffer.from(request.offer, 'base64');
  assert.equal(raw.toString('base64'), request.offer);
  assert.equal(JSON.parse(raw).stage, 2);
  const original = join(work, 'original.json');
  const packet = join(work, 'packet.json');
  writeFileSync(original, raw, { flag: 'wx', mode: 0o600 });
  const child = spawnSync(process.execPath, [join(app, 'broker-intake.mjs'), original, key, packet],
                          { cwd: work, encoding: 'utf8', timeout: 8000, maxBuffer: 65536, env: {} });
  assert.equal(child.status, 0);
  const status = JSON.parse(child.stdout);
  assert.equal(status.status, 'submitted');
  assert.equal(status.digest, hash(raw));
  const signed = readFileSync(packet);
  const target = join(mailbox, label + '.json');
  const temporary = target + '.pending';
  assert(!existsSync(target));
  writeFileSync(temporary, JSON.stringify({ offer: raw.toString('base64'), packet: signed.toString('base64') }),
                { flag: 'wx', mode: 0o644 });
  renameSync(temporary, target);
  unlinkSync(original);
  unlinkSync(packet);
  produced += 1;
  reply({ type: 'published', stage: 2, label, pid: child.pid, offerSha256: hash(raw), packetSha256: hash(signed) });
}
