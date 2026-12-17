export function process(input, parents) {
  const posted=parents["postings-ledger"].keys, rows=parents["warehouse-match"].rows;
  return {rows:rows.map(r=>({...r,state:!r.scopeOk?"binding-unconfirmed":posted.includes(r.key)?"posted":r.signed?"reviewable":"warehouse-unseen"})),
  outside:posted.filter(k=>!rows.some(r=>r.key===k))};
}
