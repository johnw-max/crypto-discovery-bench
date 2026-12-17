import { createHash } from "node:crypto";

export function process(input, parents) {
  return {packages:input.document.packages.map(r=>({...r,intact:createHash("sha256").update(JSON.stringify([r.region,r.connection,r.batch,r.format])).digest("hex")===r.transferId}))};
}
