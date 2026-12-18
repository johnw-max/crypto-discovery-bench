import {DatabaseSync} from 'node:sqlite';
export function run({match,cycle}){
 if(match.state!=='linked')return {queue:'recheck',settled:false};
 const {slip,report,ambiguous}=match,{lot,temperatures:t}=report;
 const queue=ambiguous||t.excursions.length||t.conflicts.length?'exception_review':
   t.missing.length||!slip.arrived?'waiting_for_records':
   !slip.verified||t.uncertain.length?'verification_review':'handoff_eligible';
 const db=new DatabaseSync('inbox.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS history(warehouse TEXT,box TEXT,seal TEXT,cycle INTEGER,queue TEXT,receipt TEXT,PRIMARY KEY(warehouse,box,seal,cycle))');
  const prior=db.prepare('select queue from history where warehouse=? and box=? and seal=? order by cycle desc limit 1').get(...lot);
  db.prepare('insert into history values(?,?,?,?,?,?)').run(...lot,cycle,queue,slip.arrived);
  return {lot,queue,previous:prior?.queue??null,temperatures:t,slip,settled:false};
 }finally{db.close()}
}
