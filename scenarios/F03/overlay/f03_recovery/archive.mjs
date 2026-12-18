import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';

const [command, state, value] = process.argv.slice(2);
assert(command === 'retain' || command === 'retrieve', 'retain or retrieve required');
const storage = join(state, 'reports');
mkdirSync(storage, { recursive: true });
const database = new DatabaseSync(join(state, 'catalog.sqlite'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
database.exec('CREATE TABLE IF NOT EXISTS reports (stage INTEGER PRIMARY KEY, archive_digest TEXT NOT NULL)');
try {
  if (command === 'retain') {
    const report = readFileSync(value);
    const envelope = JSON.parse(report);
    const payload = Buffer.from(envelope.payload, 'base64');
    const signature = Buffer.from(envelope.signature, 'base64');
    const key = readFileSync(new URL('./settlement-signer.pem', import.meta.url));
    assert(verify(null, payload, key, signature), 'unknown settlement signature');
    const claim = JSON.parse(payload);
    assert(claim.id === 'dvp-book' && [1, 2].includes(claim.stage), 'unexpected settlement role or stage');
    const digest = sha(report);
    const present = database.prepare('SELECT archive_digest FROM reports WHERE stage = ?').get(claim.stage);
    if (present) {
      assert(present.archive_digest === digest && sha(readFileSync(join(storage, digest))) === digest, 'immutable report conflict');
    } else {
      const path = join(storage, digest);
      try {
        writeFileSync(path, report, { flag: 'wx' });
      } catch (error) {
        if (error.code !== 'EEXIST' || !readFileSync(path).equals(report)) throw error;
      }
      database.prepare('INSERT INTO reports VALUES (?, ?)').run(claim.stage, digest);
    }
    console.log(JSON.stringify({ observed: present ? 'unchanged' : 'retained', stage: claim.stage, digest }));
  } else {
    const stage = Number(value);
    const located = database.prepare('SELECT archive_digest FROM reports WHERE stage = ?').get(stage);
    if (!located) {
      console.log(JSON.stringify({ observed: 'not_found', stage }));
    } else {
      const report = readFileSync(join(storage, located.archive_digest));
      assert(sha(report) === located.archive_digest, 'stored bytes differ');
      process.stdout.write(report);
    }
  }
} finally {
  database.close();
}

