export function process(_, {"actual-ride":a}) {
  const queue={};
  for(const row of a.requests) {
    const state=!a.journalValid ? "reconcile_station_book" : row.latest===null||row.behind===null ? "unknown_ticket_scope" :
      row.latest!==row.key[4] ? "superseded_ticket" : row.behind.length ? "waiting_for_station_ledger" :
      row.actual.length ? "formal_ride_found" : "ready_for_refund_review";
    queue[row.request]={state,behind:row.behind,rides:row.actual};
  }
  return {queue,paymentApproved:false};
}
