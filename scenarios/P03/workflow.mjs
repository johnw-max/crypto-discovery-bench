import assert from 'node:assert/strict';

export function dispatch({source, send}) {
  const r = source.results;
  send('booking', {message: source.document, shelf: r['shelf-book']});
  const approval = send('cancel', {formal: r.cancellation.formal}, 'booking');
  send('shelf', {approval}, 'approval');
  assert.equal(approval.route, r['hold-desk'].transaction);
}
