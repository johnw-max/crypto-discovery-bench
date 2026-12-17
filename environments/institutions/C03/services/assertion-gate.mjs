export function process(input, parents) {
  const {cache}=parents["cache-gap"];
  return {valid:parents["ack-correlation"].rows.filter(r=>r.intact&&r.callback&&cache.includes(r.identity)).map(r=>({assertion:r.assertion,identity:r.identity})),
  unresolved:parents["ack-correlation"].rows.filter(r=>!r.intact||!r.callback||!cache.includes(r.identity)).map(r=>r.assertion)};
}
