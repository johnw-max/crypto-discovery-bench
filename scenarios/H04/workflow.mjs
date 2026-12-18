import assert from 'node:assert/strict';

export function dispatch({source, send}) {
  const r = source.results;
  send('return', { message: source.document, check: r['signed-content'] });
  const result = send('sequence', { events: r.journal.old, official: r.policy.official }, 'mail');
  send('outbox', {}, 'decision');
  assert.equal(result.action, r.handover.action);
  assert.equal(result.latest, r.handover.latestSequence);
}
