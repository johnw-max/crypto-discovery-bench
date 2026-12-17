export function process(input, parents) {
  const {rows,invalid}=parents["relay-inbox"], keys=new Map();
  for(const row of rows){const k=JSON.stringify([row.channel,row.queue,row.id]);const before=keys.get(k);
   if(before===undefined||(before.verified_at??"")<(row.verified_at??""))keys.set(k,row);}
  return {keys:[...keys.entries()], duplicates:rows.length-keys.size, invalid};
}
