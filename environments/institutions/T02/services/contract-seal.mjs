export function process(input, parents) {
  return {rows:parents["cdr-envelope"].notices.map(r=>({...r, key:JSON.stringify([r.contract,r.currency,r.batch])}))};
}
