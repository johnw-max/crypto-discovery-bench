import assert from 'node:assert/strict';

export function dispatch({source, send, n}) {
  const r = source.results;
  send('thermograph', { cycle: n, doc: source.document, logger: r.logger, limits: r.limits });
  send('slipdesk', { cut: n === 1 ? '06:10' : '06:44', slips: r['store-slips'].rows }, 'report');
  const { previous, ...next } = send('disposition', { cycle: n }, 'match');
  assert.deepEqual(next, r.handoff);
  assert.ok(r['delta-proof'].matches);
}
