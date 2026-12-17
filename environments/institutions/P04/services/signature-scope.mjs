import {createHash} from "node:crypto";
export function process(_,p) {
  const sealed=p["seal-join"];
  return {reliable:sealed.reliable, registrations:sealed.sealed.map(r=>({
    receipt:r.receipt, serial:r.fields[3], acceptedTimestamp:r.fields[4],
    attestedFields:p.custodian.verifiedBody.includes(JSON.stringify(r.fields)) &&
      createHash("sha256").update(JSON.stringify(r.fields)).digest("hex")===r.textRef ? r.fields : null
  }))};
}
