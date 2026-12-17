export function process(input, parents) {
  const w=parents["wait-coverage"], s=parents["side-traffic"];
  return {batch:w.batch,dependencies:w.matched,offQueue:s.offQueue,invalid:s.invalid, ready:!s.invalid.length&&w.matched.length>0&&w.matched.every(row=>row.status==="in-window")};
}
