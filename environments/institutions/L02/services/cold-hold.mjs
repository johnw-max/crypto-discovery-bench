export function process(_,p) {
  const data=p["range-audit"], slip=p["seal-scope"];
  const queue=!p["delta-proof"].matches ? "recheck_transport_frame" :
    data.conflicts.length||data.excursions.length ? "exception_review" :
    data.missing.length||!slip.arrived ? "waiting_for_records" : "verification_review";
  return {queue, faults:data, slip};
}
