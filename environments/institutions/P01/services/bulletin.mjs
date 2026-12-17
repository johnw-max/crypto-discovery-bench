export function process({document}) {
  return {district:document.district,batch:document.batch,items:document.revocations,ref:document.snapshotDigest};
}
