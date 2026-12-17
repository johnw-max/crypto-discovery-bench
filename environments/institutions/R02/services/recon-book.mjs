export function process(_,p) {
  const first=p["first-sale"], review=p["review-counter"];
  return {retained:first.retained, currentPosting:first.posted, heldDifferences:review.rows, reconciliation:review.areaCents, loadAccepted:first.loadAccepted};
}
