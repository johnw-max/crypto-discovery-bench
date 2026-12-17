import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const ledger = readFileSync(join(dir,'closing-review.csv'));
const physical = new Map(), disputes = new Set(), batches = new Map();
for (const row of events.filter(e=>e.zone)) {
  const uid = JSON.stringify([row.zone,row.serial]);
  const prior = physical.get(uid);
  if (prior) {
    if (prior.batch!==row.batch || prior.unit!==row.unit || prior.quantity!==row.quantity) {
      disputes.add(row.batch);
      disputes.add(prior.batch);
    }
    continue;
  }
  physical.set(uid,row);
  if (!batches.has(row.batch)) batches.set(row.batch,new Map());
  const pieces = batches.get(row.batch);
  if (pieces.has(row.unit) || !(+row.quantity>0)) disputes.add(row.batch);
  pieces.set(row.unit,+row.quantity);
}
const slips = ledger.toString().trim().split(/\r?\n/).slice(1);
const work = [...batches].map(([batch,pieces])=>{
  const count = [...pieces.values()].reduce((sum,n)=>sum+n,0);
  const returns = events.filter(e=>e.batch===batch && e.book==='desk');
  const receipt = returns[0];
  const matched = !disputes.has(batch) && returns.length===1 && +receipt.total===count &&
    receipt.units.split(' ').sort().join(' ')===[...pieces.keys()].sort().join(' ');
  const staged = slips.filter(line=>line.split(',')[1]===batch);
  const listed = matched && staged.length===1 && staged[0]===[receipt.time,batch,count].join(',');
  return {batch,count,matched,listed,consistent:matched?listed:staged.length===0};
});
console.log(JSON.stringify({work,queueSha256:createHash('sha256').update(ledger).digest('hex')}));

