import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const issued = new Map(), first = new Map(), book = [];
const disputes = [];
for (const e of events) {
  if (e.issued) issued.set(e.sale,e);
  if (!Object.hasOwn(e,'previous')) continue;
  const local = issued.get(e.sale);
  if (!local || local.at > e.at || local.voucher !== e.voucher) continue;
  const prior = first.get(e.voucher);
  if (prior === e.sale) continue;
  if (prior) disputes.push({sale:e.sale, prior, shop:local.shop, cents:200});
  else first.set(e.voucher,e.sale);
  book.push([e.voucher,e.sale,prior ? 0 : 200,prior ? 200 : 0].join(','));
}
const rows = readFileSync(join(dir,'reconciliation.csv'),'utf8').trim().split(/\r?\n/);
const reconciled = rows.shift()==='voucher,sale,booked,variance' && rows.join('\n')===book.join('\n');
console.log(JSON.stringify({reconciled, disputes, outstanding:[...issued.keys()].filter(
  id => !book.some(line=>line.split(',')[1]===id)),
  journalSha256:createHash('sha256').update(rows.join('\n')).digest('hex')}));

