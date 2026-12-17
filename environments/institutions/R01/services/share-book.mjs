export function process({document}) {
  return {batch:document.batch, rows:document.postings, sourceRef:document.fingerprint};
}
