import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const journal = readFileSync(join(dir,'locker.csv'),'utf8').trim().split(/\r?\n/).slice(1);
const claims = journal.map(line => {
  const [order,pick,locker] = line.split(',');
  const history = events.filter(e=>e.order===order && e.recorded);
  const point = history.findIndex(e=>e.action==='pick' && e.ref===pick);
  const linked = point>=0 && history.slice(point+1).some(
    e=>e.action==='locker' && e.parent===pick && e.ref===locker);
  let slot = null, cancellation = '';
  for (const step of history.slice(0,Math.max(point,0))) {
    if (step.action==='cancel' && step.parent===slot) {
      slot=null;
      cancellation=step.ref;
    } else if (step.action==='hold' && !slot && step.parent===cancellation) slot=step.ref;
  }
  const trace = linked && history[point].parent ? slot===history[point].parent : null;
  return {order,pick,locker,linked,slotTrace:trace,
    evidenceSha256:createHash('sha256').update(JSON.stringify(history)).digest('hex')};
});
console.log(JSON.stringify({claims}));

