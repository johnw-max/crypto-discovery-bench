import assert from 'node:assert/strict';

export function dispatch({source, send}) {
  const r = source.results;
  const {rows, scope, asof} = r.registrations;
  send('docket', {envelopes: source.document.envelopes, scope, asof});
  const authorization = send('register', {registrations: rows, min: r['certificate-rule'].minApprovers}, 'decision');
  send('proof', {authorization}, 'authorization');
  assert.equal(authorization.route, r['copy-desk'].decision);
  assert.equal(authorization.serial, r['copy-desk'].serial);
}
