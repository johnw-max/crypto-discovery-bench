import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const csv = readFileSync(join(dir,'handover.csv'));
const transfers = csv.toString().trim().split(/\r?\n/).slice(1).map(row=>{
  const [before,carrier,bill,edition,manifest,custody] = row.split(',');
  const lane = events.filter(e=>e.carrier===carrier && e.bill===bill && e.lane==='desk' && e.time<before);
  const latest = lane.filter(e=>e.action==='issue').sort((a,b)=>b.edition-a.edition)[0];
  const matches = latest && latest.edition===edition && latest.manifest===manifest;
  const take = lane.filter(e=>e.action==='take' && e.edition===edition &&
      e.manifest===manifest && e.time>=latest?.time);
  const consistent = !!matches && custody===(take.length===1?'True':'False') && take.length<=1;
  return {carrier,bill,before,consistent,transferAt:consistent && take.length===1 ? take[0].time : null};
});
console.log(JSON.stringify({transfers,registerSha256:createHash('sha256').update(csv).digest('hex')}));

