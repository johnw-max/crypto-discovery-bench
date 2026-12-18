import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual as same} from 'node:util';
export function run({tape,exported,preview}){
 const db=new DatabaseSync('till.db');
 db.exec('CREATE TABLE IF NOT EXISTS till(venue TEXT,ref TEXT,serial TEXT,cents INTEGER,training INTEGER,PRIMARY KEY(venue,ref,training))');
 try {
  if(!tape.upload||tape.upload!==exported.ref||!same(tape.rows,exported.rows))return {state:'tape-mismatch'};
  const local=[];
  db.exec('BEGIN');
  for(const row of tape.rows){
   const {store,sale,serial,cents}=row;
   if(!store||!sale||!serial||!Number.isSafeInteger(cents)||cents<=0)return {state:'invalid-ticket'};
   const old=db.prepare('select * from till where venue=? and ref=? and training=?').get(store,sale,+preview);
   if(old&&(old.serial!==serial||old.cents!==cents))return {state:'sale-collision'};
   if(!old)db.prepare('insert into till values(?,?,?,?,?)').run(store,sale,serial,cents,+preview);
   local.push(row);
  }
  db.exec('COMMIT');
  return {state:'accepted-offline',local,preview,upload:tape.upload};
 }finally{db.close()}
}
