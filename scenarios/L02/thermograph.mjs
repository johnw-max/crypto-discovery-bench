import {readFileSync as read} from 'node:fs';
import {createHash,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual as same} from 'node:util';
export function run({doc,logger,limits,proof,cycle}){
 const {site,box,seal,measurements}=doc,lot=[site,box,seal];
 const digest=createHash('sha256').update(JSON.stringify({site,box,seal,measurements})).digest('hex');
 if(digest!==doc.ingest_checksum||!same(lot,logger.lot)||!same(logger.rows,measurements))return {ok:false};
 const db=new DatabaseSync('samples.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS samples(cycle INTEGER,site TEXT,box TEXT,seal TEXT,idx INTEGER,seq INTEGER,degrees INTEGER,auth INTEGER,PRIMARY KEY(cycle,site,box,seal,idx))');
  const readings=new Map(),unknown=new Set(),violations=new Set();
  const {from,until,low,high}=limits;
  const insert=db.prepare('insert into samples values(?,?,?,?,?,?,?,?)');
  db.exec('BEGIN');
  for(const [i,r] of measurements.entries()){
   const {sequence:q,temperature:v}=r;
   const auth=!!proof&&verify(null,Buffer.from(JSON.stringify([lot,q,v])),read('enrolled.pem'),Buffer.from(proof.signatures[i],'base64'));
   insert.run(cycle,...lot,i,q,v,+auth);
   if(q<from||q>until)continue;
   if(!auth)unknown.add(q);
   if(!readings.has(q))readings.set(q,new Set());
   readings.get(q).add(v);
   if(v<low||v>high)violations.add(q);
  }
  const missing=[],conflicts=[];
  for(let q=from;q<=until;q++){
   if(!readings.has(q))missing.push(q);
   else if(readings.get(q).size>1)conflicts.push(q);
  }
  db.exec('COMMIT');
  const sorted=xs=>[...xs].sort((a,b)=>a-b);
  return {ok:true,lot,distinct:readings.size,rows:measurements.length,
    temperatures:{missing,conflicts,excursions:sorted(violations),uncertain:sorted(unknown)}};
 }finally{db.close()}
}
