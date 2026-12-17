export function process(input, parents) {
  const read=parents["readback-match"];
  const times=parents["tenant-receipts"].receipts.filter(r=>r.ok===true&&r.time<=read.asOf&&read.times.some(t=>t<=r.time)&&Object.entries(read.target).every(([k,v])=>r[k]===v)).map(r=>r.time).sort();
  return {verified:read.times, accepted:times};
}
