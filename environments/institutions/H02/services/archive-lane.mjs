export function process(_,p) {
  const audit=p["part-audit"];
  if (!p.scope.allowed || !p["catalog-index"].accepted) return {route:"keep_catalog",missing:null};
  const route=audit.missing.length||audit.conflicts.length||audit.extra.length ? "reconcile_reads" :
    audit.unreadable.length ? "repeat_read" : "send_for_audit";
  return {route, ...audit, catalogReplaced:false};
}
