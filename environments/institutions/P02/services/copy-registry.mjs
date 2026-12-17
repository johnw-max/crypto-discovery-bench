export function process(_, {registrations:r}) {
  const found=[...new Set(r.rows.filter(([time,...row])=>time<=r.asof && JSON.stringify(row.slice(0,3))===JSON.stringify(r.scope)).map(row=>row[4]))];
  return {code:found.length===1 ? found[0] : null, ambiguity:found.length>1};
}
