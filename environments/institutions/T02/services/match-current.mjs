export function process(input, parents) {
  const book=new Map(parents["reply-history"].index);
  return {rows:parents["contract-seal"].rows.map(r=>({...r,matches:book.get(r.key)??[],older:[...book.values()].flat().filter(a=>a.contract===r.contract&&a.currency===r.currency&&a.batch!==r.batch).length}))};
}
