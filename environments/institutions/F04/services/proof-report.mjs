export function process(input, parents) {
  return {matches:parents["claim-match"].requests.filter(r=>r.methods.length===1).map(r=>({document:r.document,profile:r.profile,algorithm:r.methods[0]})),
   otherCallerCount:parents["caller-split"].other};
}
