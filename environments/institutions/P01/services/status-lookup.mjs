export function process(_,p) {
  const doc=p["permit-copy"];
  return {edition:doc.version, seen:p.bulletin.items===null ? null :
    p.bulletin.items.some(row=>row.number===doc.number && row.version===doc.version)};
}
