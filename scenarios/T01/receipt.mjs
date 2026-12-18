import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
const db=new DatabaseSync('activations.db');
db.exec('CREATE TABLE IF NOT EXISTS confirmations (session TEXT, region TEXT, revision TEXT, stamp TEXT, PRIMARY KEY(session,revision))');
export function run({notices,events,approval}){
 const entries=Object.entries(notices).map(([session,notice])=>{
   const {region,policy,revision}=notice;
   assert.equal(revision,createHash('sha256').update(JSON.stringify([region,policy])).digest('hex'),'incorrect notice revision');
   const batch=events.filter(e=>e[1]===session);
   const stamps=batch.map(e=>e[0]).sort(),stamp=stamps.at(-1);
   const latest=new Set(batch.filter(e=>e[0]===stamp).map(e=>e[2]));
   const status=!stamp?'pending':latest.size!==1?'conflict':!latest.has(policy)?'mismatch':!approval.includes(session)?'unapproved':'received';
   const inserted=status==='received'?db.prepare('INSERT OR IGNORE INTO confirmations VALUES(?,?,?,?)').run(session,region,revision,stamp).changes:0;
   const first=db.prepare('SELECT stamp FROM confirmations WHERE session=? AND revision=?').get(session,revision);
   return {session,region,revision,policy,status,first:first?.stamp??null,inserted};
 });
 return {entries,total:db.prepare('SELECT COUNT(*) AS c FROM confirmations').get().c};
}
