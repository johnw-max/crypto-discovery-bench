export function process(_,p) {
  const d=p["approval-desk"], pay=p.payable;
  const lane=d.instruction==="suspend"?"suspended":
    !p["binary-ledger"].consistent || pay.batch!==d.batch || pay.cents<=0 || pay.cents!==d.declared ? "reconcile":
    d.branch!=="live" || d.format!==d.current ? "format_review":
    d.reviewers.length<2 ? "awaiting_second_review":"ready_for_desk_signing";
  return {lane, pay};
}
