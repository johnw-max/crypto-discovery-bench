export function process(input, parents) {
  const p=parents["pointer-lease"], a=parents["accept-timeline"];
  return {current:p.live, evidence:a, indexAgrees:p.indexAgrees, disposition:!p.intact||!p.allowed||!p.pointer?"hold_for_reconciliation":
  !a.verified.length?"await_readback":!a.accepted.length?"await_tenant_receipt":"ready_for_commit"};
}
