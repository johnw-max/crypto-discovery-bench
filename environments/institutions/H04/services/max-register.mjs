export function process(_,{"scope-sift":s}) {
  const sequence=s.rows.length ? Math.max(...s.rows.map(row=>row[4])) : null;
  return {sequence,actions:[...new Set(s.rows.filter(row=>row[4]===sequence).map(row=>row[3]))], scope:s.key};
}
