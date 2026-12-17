export function process(input, parents) {
  const {offer}=parents["offer-control"],p=parents["path-tests"].probes;
  const match=p.filter(r=>["lane","transfer","session"].every(k=>r[k]===offer[k]));
  return {live:match.at(-1)?.result??null,other:p.length-match.length};
}
