export function process(_,p) {
  const cache=p["offline-cache"], status=p["status-lookup"];
  const disposition=!cache.eligible ? "refer_to_desk" : status.seen ? "revoked" : "valid_on_batch";
  return {disposition, edition:status.edition, batch:cache.activeBatch, backupSynced:cache.backupSynced};
}
