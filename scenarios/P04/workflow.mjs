import assert from 'node:assert/strict';
import {join} from 'node:path';
import {mkdirSync, writeFileSync} from 'node:fs';
import {generateKeyPairSync, sign} from 'node:crypto';

export function dispatch({source, send, home}) {
  const r = source.results;
  function attest(role, file, messages) {
    const pair = generateKeyPairSync('ed25519');
    const dir = join(home, role);
    mkdirSync(dir, {recursive: true});
    writeFileSync(join(dir, file), pair.publicKey.export({type:'spki', format:'pem'}));
    return Object.fromEntries(messages.map(m =>
      [m, sign(null, Buffer.from(m), pair.privateKey).toString('base64')]));
  }
  const attestations = attest('window', 'time.pem', r.custodian.verifiedBody);
  const closed = attest('custody', 'vault.pem', r.custodian.closed);
  send('window', {rows: source.document.rows, attestations, bulletin: r.bulletin});
  const result = send('custody', {closed}, 'received');
  send('registry', {}, 'joined');
  assert.deepEqual(result.accepted.map(x => [x.registration, x.documented]),
    r['signature-scope'].registrations.map(x => [x.receipt, x.attestedFields]));
}
