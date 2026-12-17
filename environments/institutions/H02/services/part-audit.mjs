export function process(_,p) {
  const parts=p["catalog-index"].sorted, seen=p["copy-isolation"].selected;
  return {missing:parts.filter(part=>!seen.some(row=>row[4]===part)),
    conflicts:parts.filter(part=>seen.filter(row=>row[4]===part).length>1),
    extra:seen.filter(row=>!parts.includes(row[4])).map(row=>row[4]),
    unreadable:seen.filter(row=>row[5]!==true).map(row=>row[4])};
}
