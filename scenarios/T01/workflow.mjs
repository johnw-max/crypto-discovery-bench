import assert from 'node:assert/strict';

export function dispatch({source, send, home}) {
  const r = source.results;
  send('receipt', { notices: source.document.policyNotice, events: r['delivery-log'].entries,
    approval: r['reg-approval'].allowed });
  const result = send('quality', { tests: r['home-probes'].entries }, 'registry');
  send('dispatch', {}, 'summary');
  assert.deepEqual([...result.confirmed].sort(), [...r['region-rollup'].confirmed].sort());
}
