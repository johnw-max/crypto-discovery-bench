import {DatabaseSync} from 'node:sqlite';
export function run({receipts,cut,counts,cycle}){
 if(!counts.ok)return {ok:false};
 const db=new DatabaseSync('registry.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS slips(ref TEXT,atTime TEXT,lane TEXT,detail TEXT,total INTEGER,first INTEGER,PRIMARY KEY(ref,atTime,lane,detail,total))');
  db.exec('BEGIN');
  for(const r of receipts){
   if(r.time>cut)continue;
   db.prepare('insert or ignore into slips values(?,?,?,?,?,?)').run(r.bill,r.time,r.lane,JSON.stringify([...r.units].sort()),r.total,cycle);
  }
  db.exec('COMMIT');
  const latest={};
  for(const row of db.prepare('select * from slips where lane=? and atTime<=? order by atTime desc').all('desk',cut)){
   const existing=latest[row.ref];
   if(!existing)latest[row.ref]={when:row.atTime,total:row.total,units:JSON.parse(row.detail),ambiguous:false};
   else if(existing.when===row.atTime)existing.ambiguous=true;
  }
  return {ok:true,counts,latest};
 }finally{db.close()}
}
