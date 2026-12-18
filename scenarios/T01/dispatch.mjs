import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('callbacks.db');
db.exec('CREATE TABLE IF NOT EXISTS work(session TEXT,revision TEXT,region TEXT,purpose TEXT,PRIMARY KEY(session,revision))');
export function run({summary}){
 const events=[];
 for (const {session,revision,region,action} of summary.rows){
   if(action==='documented'){
     const result=db.prepare('DELETE FROM work WHERE session=? AND revision=?').run(session,revision);
     events.push({session,closed:result.changes});continue;
   }
   const result=db.prepare('INSERT INTO work VALUES(?,?,?,?) ON CONFLICT(session,revision) DO UPDATE SET purpose=excluded.purpose WHERE purpose!=excluded.purpose').run(session,revision,region,action);
   events.push({session,changed:result.changes});
 }
 return {events,queue:db.prepare('SELECT * FROM work ORDER BY session,revision').all()};
}
