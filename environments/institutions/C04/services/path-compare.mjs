export function process(input, parents) {
  const blocked=new Set(parents["format-return"].rejected);
  return {jobs:parents["egress-witness"].rows.map(p=>({batch:p.batch,queue:p.route?.queue??null,ingress:p.connectionRecord?.ingress??null,
  egress:p.outbound?.method??null,state:blocked.has(p.batch)?"return":p.outbound?"sent":"pending"}))};
}
