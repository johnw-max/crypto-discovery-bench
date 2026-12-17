import { createHash } from "node:crypto";

export function process(input, parents) {
  const notices=Object.entries(input.document.policyNotice).map(([session,r])=>({session,...r,intact:createHash("sha256").update(JSON.stringify([r.region,r.policy])).digest("hex")===r.revision}));
  return {notices};
}
