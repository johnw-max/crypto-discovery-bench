import { createHash } from "node:crypto";

export function process(input, parents) {
  const good=[],bad=[];
  for(const r of input.document.runs){const [batch,digest,version,scope,signer,method,started]=r.entry;
   if(createHash("sha384").update(JSON.stringify(r.entry)).digest("hex")!==r.address)bad.push(batch);else good.push({batch,digest,version,scope,signer,method,started});}
  return {good,bad};
}
