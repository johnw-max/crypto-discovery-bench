import { createHash } from "node:crypto";

export function process(input, parents) {
  const {recordText,recordChecksum}=input.document;
  const intact=createHash("sha512").update(recordText,"utf8").digest("hex")===recordChecksum;
  return {intact,body:intact?JSON.parse(recordText):null};
}
