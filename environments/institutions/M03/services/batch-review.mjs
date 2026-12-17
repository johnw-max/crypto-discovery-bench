export function process(input, parents) {
  const delivery=new Map(parents["delivery-join"].rows.map(r=>[r.batch,r]));
  return {rows:parents["time-join"].rows.map(r=>({...r,...delivery.get(r.batch)}))};
}
