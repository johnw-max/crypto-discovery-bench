import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const indexBytes = readFileSync(join(dir,'sealed-index.json'));
const record = JSON.parse(indexBytes);
const packet = JSON.parse(readFileSync(join(dir,'appeal.json'),'utf8'));
const digest = createHash('sha256').update(indexBytes).digest('hex');
const eligible = events.filter(e=>e.report && e.case===record.case && e.object===record.object &&
    e.signature==='valid').map(e=>e.report).sort();
const indexIntact = digest===packet.index && events[0].digest===digest;
const authorized = JSON.stringify([...packet.attachments].sort())===JSON.stringify(eligible);
const destination = events.at(-1);
const copyReady = indexIntact && authorized && packet.id===destination.id &&
    packet.room===destination.room;
console.log(JSON.stringify({appeal:packet.id,indexIntact,authorized,copyReady,
  pending:events.filter(e=>e.report && e.linked && e.signature==='received').map(e=>e.report)}));

