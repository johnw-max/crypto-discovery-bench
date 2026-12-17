export function process(_, parents) {
  const item = parents["item-match"];
  const release = parents["release-check"];
  let docket = "separate_refund_review";
  if (!parents["wire-export"].exportConsistent) docket = "rebuild_receipt_export";
  else if (!release.matches) docket = "object_discrepancy";
  else if (item.verification !== "valid" || release.missing.length) docket = "pending_independent_checks";
  return { docket, report: item.report, signatureRecorded: item.verification, missingConfirmations: release.missing, continuity: parents["appeal-copy"] };
}
