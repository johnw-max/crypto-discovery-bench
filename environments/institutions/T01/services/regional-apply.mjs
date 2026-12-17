export function process(input, parents) {
  const rows=parents["delivery-log"].entries;return {matches:parents["policy-notices"].notices.map(r=>{
  const latest=rows.filter(d=>d[1]===r.session).sort((a,b)=>a[0].localeCompare(b[0])).at(-1);
  return {...r,delivery:latest?.[2]??null,arrival:latest?.[0]??null};})};
}
