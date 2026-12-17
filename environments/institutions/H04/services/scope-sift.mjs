export function process(_,p) {
  const r=p["signed-content"], key=[r.area,r.number,r.revision], current=[...key,r.action,r.seq,r.verified];
  return {key,rows:[...p.journal.old,current].filter(row=>row[5]===true && JSON.stringify(row.slice(0,3))===JSON.stringify(key) && p.policy.official.includes(row[3]))};
}
