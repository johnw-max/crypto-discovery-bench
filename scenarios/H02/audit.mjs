import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('intake.db');
db.exec('CREATE TABLE IF NOT EXISTS pending (book TEXT PRIMARY KEY,files INTEGER, state TEXT)');
export function run({evidence}){
 const {book,diagnostics,unlisted}=evidence;
 if(!book.eligible)return {route:'keep_catalog',changed:0};
 if(unlisted||diagnostics.some(x=>x.count!==1))return {route:'reconcile_reads',changed:0};
 if(diagnostics.some(x=>x.reported!==true||!x.readback))return {route:'repeat_read',changed:0};
 const applied=db.prepare("INSERT OR IGNORE INTO pending VALUES(?,?,'awaiting-review')").run(book.ref,diagnostics.length);
 return {route:'send_for_audit',changed:applied.changes};
}
