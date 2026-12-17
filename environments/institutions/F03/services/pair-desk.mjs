export function process(input, parents) {
  const open = new Set(parents.exceptions.indexes);
  const paired = parents["leg-match"].rows.filter((row, index) => !open.has(index));
  return {production:paired.filter(r=>r.environment==="prod").map(r=>r.order),exercise:paired.filter(r=>r.environment!=="prod").map(r=>r.order)};
}
