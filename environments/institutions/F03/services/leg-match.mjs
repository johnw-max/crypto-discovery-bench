export function process(input, parents) {
  const w=parents["daily-cutoff"], cash=parents["cash-timing"].rows;
  const fields=["order","day","environment","account","currency","units","amount"];
  const key=r=>JSON.stringify(fields.map(f=>r[f]));
  const custody=parents["custody-desk"].rows.filter(r=>r.time<=w.asOf);
  return { rows:custody.map(r=>{const peers=cash.filter(x=>x.order===r.order), exact=peers.filter(x=>key(x)===key(r));
    return {order:r.order,environment:r.environment,count:custody.filter(x=>key(x)===key(r)).length,cutoff:r.time>=w.cutoff,
      seen:peers.length, exact:exact.length, timely:exact.filter(x=>x.timely).length, final:exact.some(x=>x.state==="final")};})};
}
