import { createHash } from "node:crypto";

export function process(input, parents) {
  const {published,assertions}=input.document;
  return {publications:[...new Set(published)],assertions:assertions.map(r=>({...r,intact:createHash("sha256").update(JSON.stringify([r.audience,r.assertion,r.identity])).digest("hex")===r.reference}))};
}
