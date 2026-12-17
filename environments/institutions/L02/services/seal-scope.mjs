export function process(_,p) {
  const key=JSON.stringify(p.logger.lot);
  const matches=p["store-slips"].rows.filter(row=>JSON.stringify(row.slice(0,3))===key);
  return {arrived:matches[0]?.[3]??null, verified:matches.some(row=>row[4]==="valid")};
}
