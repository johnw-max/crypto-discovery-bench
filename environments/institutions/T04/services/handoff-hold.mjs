export function process(input, parents) {
  const e=parents["epoch-check"],p=parents["probe-scope"],b=parents["billing-hold"];
  return {sourceRetained:parents["offer-control"].retained,contextIndexAgrees:parents["offer-control"].indexAgrees,
  epochMatched:e.epoch,probe:p.live,otherProbes:p.other,
  effective:b.effective,reversing:b.reversing,signoffs:b.signoffs,complete:e.allowed&&p.live==="pass"&&b.effective.length===1&&b.dual};
}
