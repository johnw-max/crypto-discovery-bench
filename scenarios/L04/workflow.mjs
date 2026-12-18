import assert from 'node:assert/strict';

export function dispatch({source, send, n}) {
  const r = source.results;
  assert.deepEqual(source.document.folio, r['west-folio'].rows);
  assert.equal(source.document.folio_digest, r['west-folio'].ref);
  assert.ok(r['index-label'].valid);
  send('counter', {west: source.document, east: r['east-ledger'].rows, cycle: n});
  send('register', {receipts: r['center-counter'].receipts, cut: n === 1 ? '12:19' : '13:14', cycle: n}, 'counts');
  const result = send('joiner', {manifest: r['target-manifest'].expected, cycle: n}, 'summary');
  assert.deepEqual(result, r['close-desk']);
}
