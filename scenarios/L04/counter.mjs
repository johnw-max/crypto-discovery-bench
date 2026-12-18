import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
export function run({west,east,cycle}){
 if(createHash('sha256').update(JSON.stringify(west.folio)).digest('hex')!==west.folio_digest)return {ok:false};
 const db=new DatabaseSync('counts.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS stock(area TEXT,entry TEXT,bill TEXT,unit TEXT,pieces INTEGER,first INTEGER,PRIMARY KEY(area,entry)); CREATE TABLE IF NOT EXISTS exceptions(cycle INTEGER,bill TEXT,area TEXT,entry TEXT)');
  db.exec('BEGIN');
  let repeated=0;
  for(const [zone,serial,bill,unit,pieces] of [...west.folio,...east]){
   if(!Number.isSafeInteger(pieces)||pieces<=0)return {ok:false};
   const old=db.prepare('select * from stock where area=? and entry=?').get(zone,serial);
   if(!old)db.prepare('insert into stock values(?,?,?,?,?,?)').run(zone,serial,bill,unit,pieces,cycle);
   else if(old.bill!==bill||old.unit!==unit||old.pieces!==pieces){
    for(const key of new Set([old.bill,bill]))db.prepare('insert into exceptions values(?,?,?,?)').run(cycle,key,zone,serial);
   }else repeated++;
  }
  db.exec('COMMIT');
  const counts={};
  for(const row of db.prepare('select bill,unit,sum(pieces) total from stock group by bill,unit').all()){
   counts[row.bill]??={};counts[row.bill][row.unit]=row.total;
  }
  return {ok:true,counts,repeated,conflicts:db.prepare('select distinct bill from exceptions').all().map(x=>x.bill)};
 }finally{db.close()}
}
