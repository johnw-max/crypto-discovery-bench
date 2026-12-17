import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const batch = events.find(e => e.book === 'live' && e.dispatched);
const copy = readFileSync(join(dir,'dispatch-1.csv'));
const [columns,...lines] = copy.toString().trim().split(/\r?\n/);
const accounts = new Set();
let outgoing = 0, carry = 0, balanced = columns === 'merchant,send,carry' && lines.length > 0;
for (const line of lines) {
  const [merchant,credit,debit,...more] = line.split(',');
  if (!merchant || accounts.has(merchant) || more.length || !/^\d+$/.test(credit)
      || !/^-?\d+$/.test(debit) || +debit > 0 || (+credit && +debit)) balanced = false;
  accounts.add(merchant);
  outgoing += Number(credit);
  carry += Number(debit);
}
const accepted = balanced && !!batch && new Set(batch.reviewers).size >= 2 &&
  outgoing === batch.declared && outgoing === batch.payable;
const transport = events.some(e => e.batch === batch?.batch && e.channel === 'transport'
    && e.matched_dispatch && e.time >= batch.time);
console.log(JSON.stringify({batch:batch?.batch, outgoing, carry, accepted, transport,
  dispatchSha256:createHash('sha256').update(copy).digest('hex')}));

