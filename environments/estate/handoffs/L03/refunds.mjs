import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const register = readFileSync(join(dir,'desk.csv'));
const rows = register.toString().trim().split(/\r?\n/).slice(1);
const referrals = rows.map(row=>{
  const [at,request,version,current,coverage,observed] = row.split(',');
  const item = events.find(e=>e.asof===at && e.request===request);
  let next;
  if (!item || item.issued>at || item.received>at || item.edition!==version ||
      String(item.current)!==current || item.coverage!==coverage ||
      String(item.count??'')!==observed) next='reconcile';
  else if (version!==current) next='edition-desk';
  else if (item.rides.length) next='usage-dispute';
  else if (coverage<item.depart || observed==='') next='await-stations';
  else next='second-clerk';
  return {at,request,next};
});
console.log(JSON.stringify({referrals,deskSha256:createHash('sha256').update(register).digest('hex')}));

