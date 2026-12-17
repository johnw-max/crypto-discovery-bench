export function process(input, parents) {
  const {batch,waits}=parents["clearing-work"], m=new Map(parents["expiry-calc"].timings.map(row=>[row.key,row]));
  return {batch, matched:waits.map(row=>{const target=m.get(JSON.stringify([row.channel,row.queue,row.id])); return {id:row.id,status:target?.state??"unseen", elapsed:target?.elapsed??null};})};
}
