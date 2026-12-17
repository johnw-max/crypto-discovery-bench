import { createHash } from "node:crypto";

export function process(input, parents) {
  return {events:input.document.completionFeed.map(e=>{const digest=createHash("sha384").update(JSON.stringify([e.caller,e.document,e.profile,e.algorithm])).digest("hex");
  return {...e,intact:digest===e.auditIndex};})};
}
