import { createHash } from "node:crypto";

export function process(input, parents) {
  return {entries:input.document.entryJournal.map(r=>({...r,intact:createHash("sha256").update(JSON.stringify([r.at,r.device,r.profile,r.bindingAtEntry])).digest("hex")===r.entryIndex}))};
}
