export function process(input, parents) {
  const plan=parents["stage-notice"], gate=parents["access-window"],g=gate.grant;
  const pointer=Object.entries(plan.previous).every(([k,v])=>gate.pointer[k]===v);
  const allowed=g.tenant===plan.staged.tenant&&g.target===plan.staged.label&&g.scope==="production"&&g.action==="commit"&&g.from<=plan.at&&plan.at<=gate.at&&gate.at<g.until;
  return {pointer,allowed,live:gate.pointer,intact:plan.intact,indexAgrees:plan.indexAgrees};
}
