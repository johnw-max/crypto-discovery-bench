import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('occupancy.db');
db.exec('CREATE TABLE IF NOT EXISTS seats(ticket TEXT PRIMARY KEY, slot TEXT, version INTEGER, reason TEXT)');
export function run({request,limit}){
 const {route,slot,occurrence,alreadyKnown,revision}=request;
 db.exec('BEGIN IMMEDIATE');
 let changed=0,decision=route;
 if(alreadyKnown)db.prepare("INSERT OR IGNORE INTO seats VALUES (?,?,?, 'registered_elsewhere')").run(occurrence,slot,revision);
 if(route==='seat_ledger_intake'){
   const old=db.prepare('SELECT reason FROM seats WHERE ticket=?').get(occurrence);
   const used=db.prepare('SELECT count(*) AS used FROM seats WHERE slot=?').get(slot).used;
   if(old)decision='repeat';
   else if(!Number.isSafeInteger(limit)||limit<0)decision='requires_capacity_record';
   else if(used>=limit)decision='no_vacancy';
   else{
     changed=db.prepare("INSERT INTO seats VALUES (?,?,?, 'local_write')").run(occurrence,slot,revision).changes;
     decision='accepted';
   }
 }
 db.exec('COMMIT');
 return {decision,changed,rows:db.prepare('SELECT * FROM seats ORDER BY ticket').all()};
}
