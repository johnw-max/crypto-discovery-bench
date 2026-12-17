export function process(_,p) {
  const doc=p["permit-copy"], rules=p["desk-rules"], list=p.bulletin;
  return {inScope:doc.district===list.district && doc.district===rules.district,
    fresh:list.batch>=rules.min, bothVerified:doc.verified===true && rules.listVerified===true};
}
