import {createHash} from "node:crypto";
const csv=v=>/[",\n\r]|^\s/.test(v)?'"'+v.replaceAll('"','""')+'"':v;
export function process({index},{"issue-register":p}) {
  const ordered=[...p.bills].sort((a,b)=>a.bill.localeCompare(b.bill)||a.carrier.localeCompare(b.carrier)||a.edition-b.edition||a.manifest.localeCompare(b.manifest));
  const starts=new Map(), rows=[];
  for(const [i,b] of ordered.entries()){
    const family=JSON.stringify([b.bill,b.carrier]);
    if(!starts.has(family)) starts.set(family,i);
    rows.push([b.bill,b.carrier,starts.get(family),b.edition,b.manifest].map(v=>csv(String(v))).join(",")+"\n");
  }
  const digest=createHash("sha256").update(rows.join("")).digest("hex");
  return {ordered,consistent:index.bill_rows===ordered.length && index.carrier_scopes===starts.size && index.bill_index_sha256===digest};
}
