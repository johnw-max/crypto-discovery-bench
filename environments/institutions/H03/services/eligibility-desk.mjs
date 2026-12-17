export function process(_,p) {
  const external=p["reply-match"].confirmed;
  const eligibility=external.length===1 ? external[0] : external.length===0 && p["line-authority"].exact===1 ? "on_roster" : null;
  return {eligibility, requiresReview:eligibility===null, handoff:p["handoff-evidence"], paymentPermission:null};
}
