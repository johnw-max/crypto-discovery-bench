export function process(input, parents) {
  const recovery=new Set(parents["reg-approval"].allowed);
  return {measures:parents["home-probes"].entries.map(([at,session])=>({at,session,authorized:recovery.has(session)})), authorized:[...recovery]};
}
