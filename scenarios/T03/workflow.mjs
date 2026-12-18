import assert from 'node:assert/strict';

export function dispatch({source, send}) {
  const r = source.results;
  send('binding', { events: r['device-events'].events, entries: source.document.entryJournal });
  send('warehouse', { confirmations: r['warehouse-ledger'].keys }, 'capture');
  const report = send('monthly', { wholeLedger: r['postings-ledger'].keys }, 'consignment');
  const states = rows => rows.map(({key, state}) => [key, state]);
  assert.deepEqual(states(report.rows), states(r['usage-match'].rows));
  assert.deepEqual(report.outside, r['usage-match'].outside);
}
