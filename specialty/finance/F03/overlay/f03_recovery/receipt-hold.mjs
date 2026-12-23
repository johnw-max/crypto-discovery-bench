import { readFileSync } from 'node:fs';
import { createHash, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';

const [stageString,cashPath,exceptionsPath,pairPath,keyDirectory,ledger] = process.argv.slice(2);
const stage = Number(stageString);
const sha = value => createHash('sha256').update(value).digest('hex');
class Rejected extends Error {}
function ensure(ok,message) { if (!ok) throw new Rejected(message); }
function load(path,role) {
  const envelope=JSON.parse(readFileSync(path));
  const bytes=Buffer.from(envelope.payload,'base64');
  const signature=Buffer.from(envelope.signature,'base64');
  ensure(verify(null,bytes,readFileSync(join(keyDirectory,role+'.pem')),signature),'signature rejected for '+role);
  const doc=JSON.parse(bytes);
  ensure(doc.id===role && doc.stage===stage,'wrong role or round');
  return { value:doc.result,hash:sha(bytes) };
}
function compare() {
  ensure(stage===1 || stage===2,'unknown checkpoint');
  const cash=load(cashPath,'cash-wire');
  const exceptions=load(exceptionsPath,'exceptions');
  const pair=load(pairPath,'pair-desk');
  const excluded=new Set(pair.value.exercise);
  const official=new Set(pair.value.production);
  ensure([...excluded].every(order=>!official.has(order)),'mixed production and rehearsal approvals');
  ensure(exceptions.value.open.every(row=>!official.has(row.order) && !excluded.has(row.order)),'outstanding case already released');
  const counts=new Map();
  for (const row of cash.value.valid) {
    const {order,environment,day,ref,receiptIndex}=row;
    const identity=JSON.stringify([order,environment,day,ref??null]);
    if(!counts.has(identity))counts.set(identity,new Set());
    counts.get(identity).add(receiptIndex);
  }
  const collisions=[...counts.entries()].filter(([,view])=>view.size>1).map(([identity,view])=>({
    identity, observations:[...view].sort(), state:'held-multiple-signed-observations',
  }));
  const events={ open:exceptions.value.open, exercise:[...excluded], production:[...official], collisions };
  const inputKey=sha([cash.hash,exceptions.hash,pair.hash].join(':'));
  const db=new DatabaseSync(ledger);
  try {
    db.exec('CREATE TABLE IF NOT EXISTS intake (stage INTEGER PRIMARY KEY, anchor TEXT NOT NULL); CREATE TABLE IF NOT EXISTS held (stage INTEGER NOT NULL, item TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(stage,item));');
    const current=db.prepare('SELECT anchor FROM intake WHERE stage=?').get(stage);
    ensure(!current || current.anchor===inputKey,'conflicting batch for same round');
    if(current)return {stage,result:'unchanged',...events};
    db.exec('BEGIN');
    try {
      db.prepare('INSERT INTO intake VALUES (?,?)').run(stage,inputKey);
      const put=db.prepare('INSERT INTO held VALUES (?,?,?)');
      for(const entry of events.open)put.run(stage,'order-'+entry.order,entry.reason);
      for(const item of collisions)put.run(stage,'receipt-'+item.identity,item.state);
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    return {stage,result:'recorded',...events};
  } finally { db.close(); }
}

try { console.log(JSON.stringify(compare())); } catch (error) {
  if(!(error instanceof Rejected)) throw error;
  console.error(error.message);
  process.exitCode=3;
}
