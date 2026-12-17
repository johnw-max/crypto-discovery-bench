// Immutable values in the caller's version store. Reference IDs are not key material.
const address = x => JSON.stringify([x.tenant, x.object]);
function read(repo, scope, pointer, slot) {
  const row = repo.versions.get(JSON.stringify([scope, pointer]));
  if (!row || !slot.has(row.wrap)) throw Error("no authorised read slot");
  return {body: row.bodyDigest, attachments: row.attachmentDigest};
}
export function prepare(repo, request, audit, authority, proposed) {
  if (authority.get(request.tenant) !== "provider" || audit.tenant !== request.tenant ||
      audit.request !== request.request || audit.result !== "accepted but not committed") throw Error("not staged");
  const scope = address(request), prior = repo.head.get(scope);
  if (prior !== request.saved_pointer || proposed.wrap !== audit.to_key) throw Error("stale replacement");
  const key = JSON.stringify([scope, request.new_pointer]);
  if (repo.versions.has(key)) throw Error("duplicate version");
  repo.versions.set(key, proposed);
  return {...request, scope, prior};
}
export function commit(repo, tx, slot, acceptance) {
  const old = read(repo,tx.scope,tx.prior,slot);
  let test;
  try { test = read(repo,tx.scope,tx.new_pointer,slot); } catch { test = null; }
  if (!test || test.body !== old.body || test.attachments !== old.attachments) {
    repo.versions.delete(JSON.stringify([tx.scope,tx.new_pointer]));
    return "discarded";
  }
  if (acceptance.request !== tx.request || acceptance.object !== tx.object ||
      acceptance.tenant !== tx.tenant || !acceptance.accepted || repo.head.get(tx.scope)!==tx.prior)
    return "hold";
  repo.head.set(tx.scope,tx.new_pointer);
  return "current";
}
export function revert(repo,tx,review,slot) {
  if (!review.isolated || !review.tenantSigned || !review.recoverySigned ||
      review.latest !== tx.new_pointer || repo.head.get(tx.scope) !== review.latest) throw Error("hold for joint review");
  const checked = read(repo,tx.scope,tx.prior,slot);
  repo.head.set(tx.scope,tx.prior);
  return {checked, reread:read(repo,tx.scope,repo.head.get(tx.scope),slot)};
}
export function backupRead(archive, tenant, vintage, slot) {
  return read(archive,JSON.stringify([tenant,vintage]),"retained",slot);
}
