import assert from 'node:assert/strict';

export function dispatch({source, send}) {
  const r = source.results;
  send('reader', { doc: source.document, index: source.readerIndex });
  const intake = send('admission', { roster: r.roster.editions, entered: r.signin.scans }, 'record');
  send('capacity', { limit: null }, 'request');
  assert.equal(intake.route, r['capacity-intake'].route);
}
