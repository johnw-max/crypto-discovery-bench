import { createHash } from "node:crypto";

export function process(input, parents) {
  const valid=[],bad=[];
  for(const row of input.document.intake){
   const key=createHash("sha256").update(JSON.stringify([row.channel,row.cycle,row.batch,row.profile,row.count])).digest("hex");
   const countIsValid = Object.hasOwn(row, "count") &&
     (row.count === null || (Number.isSafeInteger(row.count) && row.count >= 0));
   if (row.sourceIndex === key && countIsValid) valid.push(row);
   else bad.push(row.batch);
  }
  return {valid,bad};
}
