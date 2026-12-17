import { createHash } from "node:crypto";

export function process(input, parents) {
  const copies=input.document.archiveTransfers.map(r=>({...r,intact:createHash("sha256").update(JSON.stringify([r.product,r.chain,r.witness])).digest("hex")===r.label}));
  return {copies};
}
