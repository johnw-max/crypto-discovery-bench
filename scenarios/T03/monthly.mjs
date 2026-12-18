import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('report.db');
db.exec('CREATE TABLE IF NOT EXISTS batch (id TEXT PRIMARY KEY,ref TEXT,posted INTEGER)');
export function run({consignment,wholeLedger}){
 const bills=new Set(wholeLedger);
 const rows=consignment.rows.map(r=>{
   const reported=bills.has(r.key);
   const old=db.prepare('SELECT posted FROM batch WHERE id=?').get(r.key);
   const state=!r.linked?'binding-unconfirmed':reported&&!r.signed?'reported-missing-stock':!reported&&old?.posted?'missing-from-later-book':reported?'posted':r.signed?'reviewable':'warehouse-unseen';
   if(r.signed&&!state.startsWith('missing-'))db.prepare('INSERT INTO batch VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET posted=excluded.posted WHERE ref=excluded.ref').run(r.key,r.revision,Number(reported));
   return {...r,state};
 });
 return {rows,outside:[...bills].filter(id=>!rows.some(r=>r.key===id)),lineCount:db.prepare('SELECT count(*) AS c FROM batch').get().c};
}
