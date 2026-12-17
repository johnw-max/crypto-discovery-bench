export function process(input, parents) {
  const book=parents["posting-ledger"].status;
  return {adjustments:parents["intake-queues"].rows.filter(r=>r.segment==="late").map(r=>({batch:r.batch,count:r.count,held:book[r.batch]==="held"}))};
}
