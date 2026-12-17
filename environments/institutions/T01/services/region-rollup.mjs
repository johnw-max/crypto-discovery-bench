export function process(input, parents) {
  const regions=parents["household-gate"].regions;
  return {regions,confirmed:regions.filter(r=>r.state==="confirmed").map(r=>r.region),deliveryCount:parents["delivery-log"].entries.length};
}
