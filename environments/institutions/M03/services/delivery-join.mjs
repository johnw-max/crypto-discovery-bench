export function process(input, parents) {
  const events=parents["dispatch-ledger"].events;
  return {rows:parents["production-filter"].production.map(r=>{const event=events.filter(e=>e.batch===r.batch&&e.at>=r.started).sort((a,b)=>a.at.localeCompare(b.at)).at(-1);
  return {batch:r.batch,dispatch:event?.entry??null,customer:r.method!=="witness"?null:event?.customer_receipt||null};})};
}
