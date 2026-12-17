import { createHash } from "node:crypto";

export function process(input, parents) {
  const rows=[], invalid=[];
  for(const {id,channel,queue,received,verified_at,relay_reference} of input.document.receipts){
   const digest=createHash("sha256").update(JSON.stringify({id,channel,queue,received,verified_at})).digest("hex");
   if(digest!==relay_reference)invalid.push(id); else rows.push({id,channel,queue,received,verified_at,relay_reference});
  }
  return {rows,invalid};
}
