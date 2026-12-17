export function process(_,p) {
  const source=p["store-index"], center=p["center-arrival"];
  const rows=[...source.rows.map(row=>({...row,arrived:center.at})),...center.competing];
  return {loadAccepted:source.accepted, rows:rows.sort((a,b)=>a.arrived.localeCompare(b.arrived))};
}
