import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('journal.db');
db.exec('CREATE TABLE IF NOT EXISTS signed_history (scope TEXT, seq INTEGER, action TEXT, PRIMARY KEY(scope,seq,action))');
export function run({mail,events,official}){
 const scope=JSON.stringify(mail.scope);
 let added=0;
 for(const e of [...events,mail.entry]){
    if(e[5]!==true||!official.includes(e[3])||!Number.isSafeInteger(e[4])||e[4]<1)continue;
    added+=db.prepare('INSERT OR IGNORE INTO signed_history VALUES(?,?,?)').run(JSON.stringify(e.slice(0,3)),e[4],e[3]).changes;
 }
 const latest=db.prepare('SELECT max(seq) AS latest FROM signed_history WHERE scope=?').get(scope).latest;
 const present=db.prepare('SELECT action FROM signed_history WHERE scope=? AND seq=? ORDER BY action').all(scope,latest);
 return {scope,latest,action:present.length===1?present[0].action:null,overlap:present.length>1,added};
}
