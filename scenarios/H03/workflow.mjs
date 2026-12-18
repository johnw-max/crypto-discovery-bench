import assert from 'node:assert/strict';
import {join} from 'node:path';
import {existsSync, mkdirSync, writeFileSync} from 'node:fs';
import {generateKeyPairSync} from 'node:crypto';

export function dispatch({source, send, home}) {
  const r = source.results;
  const dir = join(home, 'replies');
  mkdirSync(dir, {recursive: true});
  const publicFile = join(dir, 'district.pem');
  if (!existsSync(publicFile)) {
    const key = generateKeyPairSync('ed25519').publicKey;
    writeFileSync(publicFile, key.export({type: 'spki', format: 'pem'}), {flag: 'wx'});
  }
  send('roster', {query: source.document, book: r['local-roster']});
  const reply = send('replies', {envelopes: r['reply-desk'].replies}, 'caseFile');
  send('queue', {}, 'resolution');
  assert.equal(reply.eligibility, r['eligibility-desk'].eligibility);
}
