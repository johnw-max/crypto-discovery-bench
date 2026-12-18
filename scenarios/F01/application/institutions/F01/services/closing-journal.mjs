import { createHash } from "node:crypto";

export function depositControl(batch, deposit) {
  function bound(item) {
    // Scope comes from independent branch/ledger receipts, not an assertion
    // in the possession of the filing officer.
    if (!item?.record) return false;
    const raw = JSON.stringify(item.record, null, 2) + "\n";
    return createHash("sha256").update(raw).digest("hex") === item.sha256;
  }
  const d=deposit?.evidence;
  if (batch!==deposit?.batch || !bound(d?.posting) || !bound(d?.inquiry) || d.posting.record.role!=="bank-a-deposit-ledger" ||
      d.inquiry.record.mode!=="retained-read-only")
    return "withheld-missing-ledger-evidence";
  if (!bound(d.branch) || d.branch.record.batch!==batch ||
      d.branch.record.event!==97 || d.branch.record.role!=="branch-funding-adjustment")
    return "withheld-missing-branch-evidence";
  return "deposit-evidence-complete";
}

export function process(input, parents) {
  const {batch,notices,journalIndex}=input.document;
  const receipt = input.document.checkedReceipt;
  const checkedReceipt = receipt === null ? null : {
    verificationNumber: receipt.verificationNumber, label: receipt.label
  };
  const intact=createHash("sha256").update(JSON.stringify({batch,checkedReceipt,notices})).digest("hex")===journalIndex;
  let closing=depositControl(batch,input.context?.deposit_close);
  const audit=input.context?.deposit_ledger_reconciliation;
  if (closing==="deposit-evidence-complete" &&
      (audit?.verified!==true || audit.batch!==batch || audit.stage!==input.context.loan_report_stage ||
       audit.posting_event!==input.context.deposit_close.evidence.posting.record.event))
    closing="withheld-missing-independent-ledger-reconciliation";
  return {batch,receipt:intact?checkedReceipt:null,notices:intact?notices:[],intact,
    closing,closingApproved:intact && closing==="deposit-evidence-complete"};
}

