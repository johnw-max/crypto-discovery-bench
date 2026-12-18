import assert from 'node:assert/strict';

export function dispatch({source, send, n}) {
  const r = source.results;
  const book = source.document;
  assert.deepEqual(book, {watermarks: r['station-merge'].marks, entries: r['station-merge'].entries});
  send('fare', {issued: r['issued-tickets']});
  send('ledger', {book, network: r['station-policy'], cycle: n}, 'fares');
  const result = send('refund', {cycle: n}, 'journeys');
  assert.deepEqual(result, r['refund-desk']);
}
