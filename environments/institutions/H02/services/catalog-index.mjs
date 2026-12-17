import {createHash} from "node:crypto";
export function process({index},{manifest:m}) {
  const sorted=[...new Set(m.members)].sort(), duplicates=m.members.length-sorted.length;
  const lines=sorted.map((part,i)=>(i+1)+":"+JSON.stringify(part));
  const catalog=JSON.stringify(m.volume)+"/"+JSON.stringify(m.copy)+"/"+m.rev+"\n"+lines.join("\n")+"\n";
  const digest=createHash("sha384").update(catalog).digest("hex");
  const ref=createHash("sha256").update(JSON.stringify([m.volume,m.copy,m.rev,m.members])).digest("hex");
  return {sorted, accepted:duplicates===0 && index.duplicate_slots===0 && index.distinct_members===sorted.length && digest===index.catalog_sha384 && ref===m.ref};
}
