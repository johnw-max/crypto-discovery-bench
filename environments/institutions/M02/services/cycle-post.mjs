export function process(input, parents) {
  const ledger=parents["posting-ledger"].status;
  const rows=parents["intake-queues"].rows.filter(r=>r.segment==="current").map(r=>({batch:r.batch,count:r.count,posted:ledger[r.batch]==="posted"}));
  return {rows, knownPosted:rows.filter(r=>r.posted&&r.count!==null).reduce((n,r)=>n+r.count,0),missingPostedCount:rows.filter(r=>r.posted&&r.count===null).map(r=>r.batch)};
}
