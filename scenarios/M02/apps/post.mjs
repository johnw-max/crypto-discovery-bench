import {DatabaseSync} from 'node:sqlite';
import {open,run,requireFact,hash} from './seal.mjs';
run(({intake,envelopes,memo},{pins,session})=>{
 const accepted=open(intake,'n567',pins);
 requireFact(session===accepted.session,'intake session');
 const rows=accepted.answer.table.filter(x=>x.channel==='field');
 requireFact(memo.rows.length===rows.length&&memo.rows.every((x,i)=>
   ['batch','channel','profile','cycle','count'].every(k=>x[k]===rows[i][k])),'header mismatch');
 const db=new DatabaseSync('published.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS batches(batch TEXT PRIMARY KEY, original TEXT NOT NULL); CREATE TABLE IF NOT EXISTS readings(device TEXT,period INTEGER,seq INTEGER,value INTEGER,batch TEXT,PRIMARY KEY(device,period,seq));BEGIN IMMEDIATE');
  const routes={};let inserted=0;
  for(const r of rows){
    const current=r.cycle===memo.cycle;
    const code=memo.status[r.batch];
    const path=current?(code==='posted'?'posted':'current-cycle-awaiting-post'):r.cycle>memo.cycle?'future-cycle':code==='held'?'held-adjustment':'late-adjustment';
    requireFact(memo.routes[r.batch].route===path && memo.routes[r.batch].count===r.count && memo.routes[r.batch].profile===r.profile,'publication route');
    routes[r.batch]=path;
    if(path!=='posted'||r.count===null)continue;
    const original=envelopes.find(x=>hash(x)===r.original);
    requireFact(original,'missing original');
    const prior=db.prepare('SELECT original FROM batches WHERE batch=?').get(r.batch);
    if(prior){requireFact(prior.original===r.original,'changed batch');continue}
    db.prepare('INSERT INTO batches VALUES(?,?)').run(r.batch,r.original);
    const save=db.prepare('INSERT INTO readings VALUES (?,?,?,?,?)');
    for(const a of open(original,r.profile,pins).answer.readings){
      save.run(a.device,a.cycle,a.seq,a.value,r.batch);
      inserted++;
    }
  }
  const rollup=db.prepare('SELECT batch,count(*) AS meters,sum(value) AS sampleUnits FROM readings GROUP BY batch ORDER BY batch').all();
  requireFact(rollup.reduce((n,row)=>n+row.meters,0)===memo.postedTotal,'count reconciliation');
  db.exec('COMMIT');
  return {routes,rollup,inserted,anchor:memo.anchor,intake:hash(intake)};
 }finally{db.close()}
});
