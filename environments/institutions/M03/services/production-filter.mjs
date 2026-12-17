export function process(input, parents) {
  const rows=parents["report-folders"].good;
  return {production:rows.filter(r=>r.scope==="production"),laboratory:rows.filter(r=>r.scope!=="production").map(r=>r.batch)};
}
