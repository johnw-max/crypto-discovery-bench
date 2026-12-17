export function process(input, parents) {
  const rows=parents["intake-queues"].rows;
  return {outOfCycle:rows.filter(r=>r.segment==="future"||r.segment==="non-billing").map(r=>r.batch),
  unknown:parents["adjustment-path"].adjustments.filter(r=>r.count===null).map(r=>r.batch)};
}
