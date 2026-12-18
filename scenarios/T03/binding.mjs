import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
const db=new DatabaseSync('visits.db');
db.exec('CREATE TABLE IF NOT EXISTS visits (id TEXT PRIMARY KEY, pin TEXT, assignment TEXT)');
export function run({entries,events}){
 const result=[];
 for(const entry of entries){
   const {at,device,profile,bindingAtEntry,entryIndex}=entry;
   assert.equal(createHash('sha256').update(JSON.stringify([at,device,profile,bindingAtEntry])).digest('hex'),entryIndex,'changed entry');
   const key=at+'/'+device;
   const b=events.filter(([time,type,id])=>time<=at&&type==='bind'&&id===device).sort(([a],[b])=>a.localeCompare(b));
   const last=b.at(-1);
   const choices=new Set(b.filter(r=>r[0]===last?.[0]).map(x=>x[3]));
   const saw=events.some(([time,type,id,p])=>type==='entry'&&id===device&&time===at&&p===profile);
   const linked=saw&&last&&choices.size===1&&last[0]<at&&last[3]===profile&&bindingAtEntry===profile;
   if(linked){
     db.prepare('INSERT OR IGNORE INTO visits VALUES(?,?,?)').run(key,entryIndex,profile);
     assert.equal(db.prepare('SELECT pin FROM visits WHERE id=?').get(key).pin,entryIndex,'conflicting visit');
   }
   result.push({key,profile,revision:entryIndex,linked:!!linked});
 }
 return {result,recorded:db.prepare('SELECT count(*) AS c FROM visits').get().c};
}
