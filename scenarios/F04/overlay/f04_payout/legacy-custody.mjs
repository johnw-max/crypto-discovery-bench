import { createCipheriv, randomBytes, createHash, sign } from 'node:crypto';
import { writeFileSync, readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const [format, archiveSigner, oldSigner, keyPath, target] = process.argv.slice(2);
assert(['legacy-v1', 'current-v2'].includes(format));
const key = readFileSync(keyPath);
assert.equal(key.length, 32);
const certificate = Buffer.from(JSON.stringify({ kind:'legacy-insurance-documents', task:'031',
  entries:[
    { reference:'OLD-POLICY-DEMO-17', role:'s01', schema:'original-policy-v1' },
    { reference:'OLD-PAYMENT-RECEIPT-DEMO-29', role:'s03', schema:'original-payment-receipt-v1' }
  ] }));
const envelope = Buffer.from(JSON.stringify({
  payload:certificate.toString('base64'),
  signature:sign(null,certificate,readFileSync(oldSigner)).toString('base64')
}));
const nonce = randomBytes(12);
const keyId = createHash('sha256').update(key).digest('hex');
const header = { format, task:'031', algorithm:'AES-256-GCM', keyId };
const cipher = createCipheriv('aes-256-gcm',key,nonce);
cipher.setAAD(Buffer.from(JSON.stringify(header)));
const encrypted = Buffer.concat([cipher.update(envelope),cipher.final()]);
const boxed=Buffer.from(JSON.stringify({ header, nonce:nonce.toString('base64'),
  tag:cipher.getAuthTag().toString('base64'), ciphertext:encrypted.toString('base64') }));
writeFileSync(target, JSON.stringify({ payload:boxed.toString('base64'),
  signature:sign(null,boxed,readFileSync(archiveSigner)).toString('base64') })+'\n', {flag:'wx'});
console.log(JSON.stringify({ status:'retained', task:'031', format, objects:2 }));
