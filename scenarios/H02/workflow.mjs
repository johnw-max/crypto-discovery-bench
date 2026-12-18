import assert from 'node:assert/strict';
import {join} from 'node:path';
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

export function dispatch({source, send, home}) {
  const r = source.results;
  const dir = join(home, 'media');
  mkdirSync(dir, {recursive: true});
  const parts = {};
  const doc = source.document;
  let i = 0;
  for (const id of doc.manifest[3]) {
    const name = 'slice-' + (++i) + '.dat';
    const bytes = Buffer.from(JSON.stringify({
      synthetic: true, id, version: doc.manifest.slice(0, 3), body: 'void form ' + i
    }));
    const target = join(dir, name);
    if (!existsSync(target)) writeFileSync(target, bytes, {flag: 'wx'});
    assert.deepEqual(readFileSync(target), bytes);
    parts[id] = {name, digest: createHash('sha256').update(bytes).digest('hex')};
  }
  send('catalog', {doc, policy: r.policy, parts});
  send('media', {events: r['read-journal'].events}, 'book');
  const result = send('audit', {}, 'evidence');
  assert.equal(result.route, r['archive-lane'].route);
}
