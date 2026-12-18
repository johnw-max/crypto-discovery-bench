import {DatabaseSync} from 'node:sqlite';
import {entries} from './accounts.mjs';
import {sequence} from './sequence.mjs';
import {readFileSync as read} from 'node:fs';
import {serve,verifyOffer,openTicket,requireValue} from './link.mjs';
const issuer=read('origin.pem'),holder=read('holder.pem');
const {origin}=JSON.parse(read('ledger.json'));
const db=new DatabaseSync('bills.db');
db.exec('CREATE TABLE IF NOT EXISTS charges(lane TEXT,session TEXT,id TEXT, PRIMARY KEY(lane,session,id)); CREATE TABLE IF NOT EXISTS requested(lane TEXT,session TEXT,id TEXT,PRIMARY KEY(lane,session,id),FOREIGN KEY(lane,session,id) REFERENCES charges); CREATE TABLE IF NOT EXISTS applied(stage INTEGER PRIMARY KEY,wire TEXT,token TEXT);');
serve('charges',({packet,stage,ticket,source})=>{
 const doc=verifyOffer(packet,issuer,stage,origin);
 const signed=openTicket(ticket,holder,'holder',doc);
 requireValue(signed.status==='retained','unbound-holder');
 const {wire,context_reference:context,offer:{lane,session}}=doc;
 sequence(db,'applied',stage,wire);
 const {snapshot,receipt}=entries(doc,source);
 const fingerprint=JSON.stringify(snapshot);
 const previous=db.prepare('SELECT wire,token FROM applied WHERE stage=?').get(stage);
 if(previous)requireValue(previous.wire===wire&&previous.token===fingerprint,'batch-conflict');
 const mark=db.prepare('SELECT COALESCE(MAX(stage),0) AS last FROM applied').get().last;
 requireValue(previous?stage===mark:stage===mark+1,'out-of-order');
 if(!previous){
   const prior=db.prepare('SELECT token FROM applied ORDER BY stage DESC LIMIT 1').get();
   const history=prior?JSON.parse(prior.token):[];
   requireValue(history.length<=snapshot.length&&JSON.stringify(snapshot.slice(0,history.length))===JSON.stringify(history),'unreconciled-history');
   const delta=snapshot.slice(history.length);
   db.exec('BEGIN IMMEDIATE');
   try{
     for(const item of delta){
       const {lane,session,id,action,state}=item;
       requireValue([lane,session,id].every(x=>typeof x==='string'&&x.trim())&&state==='effective','bad-bill');
       if(action==='posted')db.prepare('INSERT INTO charges VALUES(?,?,?)').run(lane,session,id);
       else{
         requireValue(action==='reversal requested','unexpected-action');
         requireValue(db.prepare('SELECT 1 FROM charges WHERE lane=? AND session=? AND id=?').get(lane,session,id),'unmatched-bill');
         db.prepare('INSERT OR IGNORE INTO requested VALUES(?,?,?)').run(lane,session,id);
       }
     }
     db.prepare('INSERT INTO applied VALUES(?,?,?)').run(stage,wire,fingerprint);
     db.exec('COMMIT');
   }catch(err){db.exec('ROLLBACK'); throw err}
 }
 const posted=db.prepare('SELECT id FROM charges WHERE lane=? AND session=? ORDER BY id').all(lane,session);
 const pending=db.prepare('SELECT id FROM requested WHERE lane=? AND session=? ORDER BY id').all(lane,session);
 return {stage,context,wire,sourceDigest:receipt,effective:posted.map(x=>x.id),requests:pending.map(x=>x.id),duplicate:Boolean(previous)};
});
