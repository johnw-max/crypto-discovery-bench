export function process(_,p) {
  const scope=p["ward-scope"], frame=p["snapshot-frame"];
  return {eligible:frame.consistent && frame.presence==="provided" && scope.inScope && scope.fresh && scope.bothVerified,
    activeBatch:p.bulletin.batch, backupSynced:null};
}
