export function process(_,p) {
  const s=p["signature-scope"];
  return {registrations:s.reliable?s.registrations:[], journalReview:!s.reliable, qualificationReviewed:false};
}
