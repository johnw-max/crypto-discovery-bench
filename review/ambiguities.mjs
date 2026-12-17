// Isolate a single change behind each intake. Never overwrite the signed run.
import {readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
const folder=process.argv[2];
assert(folder,'node review/ambiguities.mjs OBSERVED_ROOT');
async function review(tag,change) {
  const kit=new URL('../environments/institutions/'+tag+'/services/',import.meta.url);
  const {nodes}=JSON.parse(readFileSync(new URL('graph.json',kit)));
  const records=new Map();
  for(const n of nodes){
    assert(/^[a-z][a-z0-9-]{0,17}$/.test(n.id));
    const data=JSON.parse(readFileSync(join(resolve(folder),tag,'round-2','transactions',n.id+'.input.json')));
    change(n.id,data);
    const parents=Object.fromEntries(n.parents.map(id=>[id,structuredClone(records.get(id))]));
    const worker=await import(new URL(n.id+'.mjs',kit));
    records.set(n.id,await worker.process(data,parents));
  }
  return records.get(nodes.at(-1).id);
}
// Independent single-writer control. The database exists only for this exercise.
function writer(){
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE entries (ref TEXT PRIMARY KEY, body TEXT NOT NULL)');
  const put=db.prepare('INSERT INTO entries(ref,body) VALUES (?,?)');
  const get=db.prepare('SELECT body FROM entries WHERE ref=?');
  const count=()=>db.prepare('SELECT count(*) AS n FROM entries').get().n;
  function commit(rows){
    db.exec('BEGIN');
    try{
      for(const [ref,body] of rows){
        const existing=get.get(ref);
        if(!existing)put.run(ref,body);
        else if(existing.body!==body){db.exec('ROLLBACK');return 'conflict'}
      }
      db.exec('COMMIT');return 'committed';
    }catch(e){db.exec('ROLLBACK');throw e}
  }
  return {commit,count,close:()=>db.close()};
}
const pair=[],controls=[];
for(const action of ['append','prepend']){
  let ambiguous=false;
  const result=await review('H01',(id,input)=>{
    if(id!=='roster')return;
    const slots=input.context.schedule;
    const [campus,date,session,revision]=slots[0];
    const conflict=[campus,date,session,revision+1];
    if(action==='append')slots.push(conflict);
    else slots.unshift(conflict);
    const versions=slots.filter(s=>s[0]===campus&&s[1]===date&&s[2]===session).map(s=>s[3]);
    ambiguous=new Set(versions).size>1;
    const ledger=writer();
    const key=JSON.stringify([campus,date,session]);
    assert.equal(ledger.commit(versions.map(v=>[key,String(v)])),'conflict');
    assert.equal(ledger.count(),0);
    controls.push('rolled back');
    assert.equal(ledger.commit([[key,String(revision)]]),'committed');
    assert.equal(ledger.count(),1);
    ledger.close();
  });
  assert(ambiguous);
  assert(!result.committed);
  pair.push(result.route);
}
let lines;
const once=await review('M04',()=>{});
const twice=await review('M04',(id,input)=>{
  if(id==='offers-desk'){
    input.context.offers.push(structuredClone(input.context.offers[0]));
    lines=input.context.offers;
  }
});
const unique=x=>[...new Set(x.confirmedOffers)].sort();
assert.deepEqual(unique(once),unique(twice));
assert.equal(once.usableUnits,twice.usableUnits);
assert.notEqual(pair[0],pair[1]);
assert.equal(twice.confirmedOffers.length,once.confirmedOffers.length+1);
const awards=writer();
const entries=lines.filter(r=>unique(twice).includes(r.id)).map(r=>[JSON.stringify([r.contract,r.slot,r.id]),JSON.stringify([r.receipt,r.units])]);
assert(entries.length>=2);
assert.equal(awards.commit(entries),'committed');
assert.equal(awards.commit(entries.slice().reverse()),'committed');
const committedRows=awards.count();
assert.equal(committedRows,unique(twice).length);
assert.equal(awards.commit([[entries[0][0],JSON.stringify([lines[0].receipt,lines[0].units+1])]]),'conflict');
assert.equal(awards.count(),committedRows);
awards.close();
console.log(JSON.stringify({
  simulated:true,singleWriterControl:{rosterConflicts:controls,committedRows,changedQuantityRejected:true},
  H01:{routes:pair,orderSensitive:pair[0]!==pair[1],conflictingRevisions:true,committed:false},
  M04:{rawRowCounts:[once.confirmedOffers.length,twice.confirmedOffers.length],
    distinctOfferCount:unique(twice).length,quantityChanged:false}
},null,2));
