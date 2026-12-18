import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual as same} from 'node:util';
export function run({merged,statement}){
 if(merged.state!=='sorted')return {state:'review'};
 const claims={};
 for(const diff of merged.extra)claims[diff.store]=(claims[diff.store]||0)+diff.cents;
 if(!statement.loadAccepted||!same(statement.reconciliation,claims)||statement.currentPosting!==merged.total||!same(statement.retained,merged.retained)||!same(statement.heldDifferences,merged.extra))return {state:'dispute'};
 const db=new DatabaseSync('regional.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS held(serial TEXT,store TEXT,sale TEXT,cents INTEGER,PRIMARY KEY(serial,store,sale))');
  if(!merged.preview)for(const diff of merged.extra)
   db.prepare('insert or ignore into held values(?,?,?,?)').run(diff.serial,diff.store,diff.extraSale,diff.cents);
  return {state:merged.preview?'practice':'accounted',productionDelta:merged.preview?0:merged.total,
   held:db.prepare('select * from held order by serial,store,sale').all()};
 }finally{db.close()}
}
