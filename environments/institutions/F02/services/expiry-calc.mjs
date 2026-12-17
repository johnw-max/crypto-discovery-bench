export function process(input, parents) {
  const {limits}=parents["queue-sla"], {keys}=parents.dedupe;
  const seconds=s=>s.split(":").reduce((n,t)=>n*60+Number(t),0);
  return { timings:keys.map(([key,row])=>{const elapsed=row.verified_at===null?null:seconds(row.verified_at)-seconds(row.received);
   const policy=limits[row.queue];
   return {key,elapsed,limit:policy??null,reference:row.relay_reference,state:elapsed===null?"pending":policy===undefined?"policy-unknown":
   elapsed<0||elapsed>policy*60?"expired":"in-window"};})};
}
