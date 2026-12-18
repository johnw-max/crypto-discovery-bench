import {DatabaseSync} from 'node:sqlite';
import {worker,check,authenticate,hash} from './proof.mjs';
worker(({review,drawing,ticket,permit,dbPath},ctx,id)=>{
 check(id==='n570' && dbPath==='shift.db','ledger');
 const r=authenticate(review,drawing.reviewer,ctx);
 const p=authenticate(permit,'n746',ctx).licenses[r.line];
 check(hash(drawing)===hash(p.drawing) && hash(permit)===r.permitHash && hash(ticket)===r.ticketHash && r.lot===ticket.lot && r.article===ticket.article,'mismatched docket');
 const db=new DatabaseSync(dbPath);
 try {
   db.exec('CREATE TABLE IF NOT EXISTS lots (lot TEXT PRIMARY KEY, article TEXT NOT NULL UNIQUE, equipment TEXT NOT NULL, docket TEXT NOT NULL)');
   const rows=()=>db.prepare('SELECT * FROM lots ORDER BY lot').all();
   const prior=rows();
   let action='held';
   if(r.obstacles.length===0 && p.current && p.scope==='production' && p.active===r.active && r.within && r.lot && r.article){
     const digest=hash(review);
     const existing=prior.find(x=>x.lot===r.lot||x.article===r.article);
     if(!existing){
       db.prepare('INSERT INTO lots VALUES (?,?,?,?)').run(r.lot,r.article,r.line,digest);
       action='posted';
     }else action=existing.docket===digest?'duplicate':'conflict';
   }
   return {action,prior,rows:rows(),reviewHash:hash(review)};
 }finally{db.close()}
});
