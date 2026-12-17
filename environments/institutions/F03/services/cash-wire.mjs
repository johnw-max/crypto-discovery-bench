import { createHash } from "node:crypto";

export function process(input, parents) {
  const valid=[], bad=[];
  for(const r of input.document.receipts){ const data=[r.order,r.day,r.environment,r.account,r.currency,r.units,r.amount,r.time,r.state,r.ref??null];
  const checksum=createHash("sha256").update(JSON.stringify(data)).digest("hex"); if(checksum===r.receiptIndex)valid.push(r);else bad.push(r.order);}
  return {valid,bad};
}
