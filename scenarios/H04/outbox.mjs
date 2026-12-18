import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('outbox.db');
db.exec('CREATE TABLE IF NOT EXISTS queue (scope TEXT, seq INTEGER, intent TEXT, state TEXT, PRIMARY KEY(scope, seq))');
export function run({decision}){
 const {scope,latest,action,overlap}=decision;
 if(overlap||!action){
   if(overlap)db.prepare("UPDATE queue SET state='review' WHERE scope=? AND seq<=?").run(scope,latest);
   return {mode:overlap?'review':'unknown',sent:false,created:0};
 }
 db.exec('BEGIN IMMEDIATE');
 db.prepare("UPDATE queue SET state='superseded' WHERE scope=? AND seq<?").run(scope,latest);
 const added=db.prepare("INSERT OR IGNORE INTO queue VALUES(?,?,?,'pending')").run(scope,latest,action).changes;
 db.exec('COMMIT');
 return {mode:action,created:added,sent:false};
}
