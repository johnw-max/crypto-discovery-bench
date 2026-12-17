import { createHash } from "node:crypto";

export function process(input, parents) {
  const notices=input.document.notices.map(r=>({...r,intact:createHash("sha384").update(JSON.stringify([r.contract,r.currency,r.batch,r.amount])).digest("hex")===r.transfer}));
  return {notices};
}
