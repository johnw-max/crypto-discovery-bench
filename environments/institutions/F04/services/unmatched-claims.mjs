export function process(input, parents) {
  return {open:parents["claim-match"].requests.filter(r=>r.methods.length!==1).map(r=>({document:r.document,state:r.methods.length?"ambiguous":"unseen"}))};
}
