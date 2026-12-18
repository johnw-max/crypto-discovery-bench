export function process(input, parents) {
  const s=parents["station-check"], r=parents["response-desk"], d=parents["replay-counter"];
  const close=parents["closing-journal"];
  if (close?.closingApproved!==true) return {state:close?.closing ?? "withheld-missing-closing-evidence",label:null};
  const control=input.context?.close_control;
  if (control?.approved!==true || control.stage!==input.context.loan_report_stage || control.batch!==input.context.controlBatch)
    return {state:"withheld-missing-independent-close",label:null};
  const a=input.context?.staff_approval;
  if (a?.accepted!==true || a.stage!==input.context.loan_report_stage || a.batch!==input.context.controlBatch)
    return {state:"withheld-missing-staff-approval",label:null};
  return {state:!r.sameBatch?"unrelated-batch":!s.checked?"receipt-unchecked":d.duplicate?"reply-ambiguous":!d.available?"reply-unseen":"ready",label:s.label};
}
