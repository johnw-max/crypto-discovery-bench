import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('followup.db');
db.exec('CREATE TABLE IF NOT EXISTS reports (reference TEXT, stamp TEXT, channel TEXT, UNIQUE(reference,stamp,channel));CREATE TABLE IF NOT EXISTS tasks (reference TEXT PRIMARY KEY, purpose TEXT)');
export function run({resolution}){
 const {reference,time,channel,eligibility,conflict}=resolution;
 const event=db.prepare('INSERT OR IGNORE INTO reports VALUES (?,?,?)').run(reference,time,channel).changes;
 const purpose=conflict?'compare-replies':eligibility==='on_roster'?'record-reply':'await-review';
 const changed=db.prepare('INSERT INTO tasks VALUES(?,?) ON CONFLICT(reference) DO UPDATE SET purpose=excluded.purpose WHERE purpose!=excluded.purpose').run(reference,purpose).changes;
 return {purpose,changed,event,count:db.prepare('SELECT count(*) AS ct FROM tasks').get().ct};
}
