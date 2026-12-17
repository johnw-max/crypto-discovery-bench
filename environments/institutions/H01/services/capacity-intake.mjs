export function process(_, p) {
  const trust = p["trust-desk"];
  let route = "seat_ledger_intake";
  if (!trust.frameUsable) route = "diagnose_reader_frame";
  else if (!trust.issuerKnown) route = "issuer_review";
  else if (!p["revision-check"].sameRevision) route = "schedule_review";
  else if (p["check-in"].duplicate) route = "duplicate_read";
  return {route, reader:trust.reader, capacityChangeRequested:route === "seat_ledger_intake", committed:false};
}
