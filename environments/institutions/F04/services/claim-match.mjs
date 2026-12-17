export function process(input, parents) {
  const slots=new Map(parents["proof-index"].slots);
  return {requests:parents["claim-requests"].pending.map(r=>({...r,methods:slots.get(JSON.stringify([r.document,r.profile]))??[]}))};
}
