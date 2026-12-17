export function process(_,p) {
  const review={};
  for(const r of p["three-way"].matches) {
    const state=!r.recordsMatch?"reconcile_area_records":!r.receivedAt?"waiting_for_current_receipt":
      !r.receiptMatches?"receipt_detail_discrepancy":"ready_for_close_review";
    review[r.bill]={state,pieceCounts:r.counts, matchedAt:r.receiptMatches?r.receivedAt:null};
  }
  return {review,closed:false};
}
