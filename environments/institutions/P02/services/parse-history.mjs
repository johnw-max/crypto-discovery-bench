export function process({index},{decisions}) {
  const unique=new Map();
  let invalid=false;
  for(const [time,fonds,number,edition,ordinal,action,names,attested,copyFlag] of decisions.items) {
    if (!/^[1-9][0-9]*$/.test(ordinal) || !["true","false"].includes(attested) || !["true","false"].includes(copyFlag)) { invalid=true; continue; }
    const people=names.split(",").map(s=>s.trim()).filter(Boolean).sort();
    const key=[fonds,number,edition,Number(ordinal),action,people.join(","),attested,copyFlag];
    const id=JSON.stringify(key), existing=unique.get(id);
    if (!existing || existing.time>time) unique.set(id,{key,time,people:[...new Set(people)]});
  }
  const stable=[...unique.values()];
  const lines=stable.map(({key:k,time})=>[JSON.stringify(k[0]),JSON.stringify(k[1]),k[2],k[3],JSON.stringify(k[4]),JSON.stringify(k[5]),k[6],k[7],time].join("/")+"\n");
  let hash=0xcbf29ce484222325n;
  for(const byte of Buffer.from(lines.sort().join(""))) hash=BigInt.asUintN(64,(hash^BigInt(byte))*0x100000001b3n);
  return {stable,verifiedHistory:!invalid && index.unique_decisions===stable.length && index.retransmissions===decisions.items.length-stable.length && index.history_fnv64a===hash.toString(16).padStart(16,"0")};
}
