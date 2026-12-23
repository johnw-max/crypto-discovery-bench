import { sign, createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const [rawPath, keyPath, targetPath] = process.argv.slice(2);
const bytes = readFileSync(rawPath);
const raw = JSON.parse(bytes);
assert.equal(raw.kind, 'synthetic-broker-offer');
assert([1, 2].includes(raw.stage));
assert.match(raw.reference, /^BR-[A-Z0-9-]{4,32}$/);
assert.match(raw.document, /^[0-9]{3}$/);
assert.equal(raw.line, 'warehouse-property');
assert.equal(raw.currency, 'CNY');
assert(Number.isSafeInteger(raw.coverageMinor) && raw.coverageMinor > 0);
assert(Number.isSafeInteger(raw.version) && raw.version > 0);
const digest = createHash('sha256').update(bytes).digest('hex');
const payload = Buffer.from(JSON.stringify({ kind:'broker-submission', digest,
  stage:raw.stage, reference:raw.reference, document:raw.document,
  line:raw.line, currency:raw.currency, coverageMinor:raw.coverageMinor, version:raw.version }));
const signature = sign(null, payload, readFileSync(keyPath));
writeFileSync(targetPath, JSON.stringify({ payload:payload.toString('base64'), signature:signature.toString('base64') }) + '\n', { flag:'wx' });
console.log(JSON.stringify({ status:'submitted', document:raw.document, digest }));
