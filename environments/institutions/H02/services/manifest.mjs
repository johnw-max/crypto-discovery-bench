export function process({document}) {
  const [volume,copy,rev,members]=document.manifest;
  return {volume,copy,rev,members,ref:document.manifestRef};
}
