import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('receipts.db');
db.exec('CREATE TABLE IF NOT EXISTS receipt(textRef TEXT PRIMARY KEY, label TEXT, evidence TEXT, fields INTEGER)');
export function run({joined}){
 let added=0;
 for(const {textRef,ref,registration,documented} of joined.accepted)
  added+=db.prepare('INSERT OR IGNORE INTO receipt VALUES(?,?,?,?)').run(textRef,registration,ref,documented?.length??null).changes;
 return {reg:db.prepare('SELECT * FROM receipt ORDER BY label').all(),added};
}
