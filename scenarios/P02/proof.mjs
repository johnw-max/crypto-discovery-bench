import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
const db=new DatabaseSync('copies.db');
db.exec('CREATE TABLE IF NOT EXISTS drafts (dossier TEXT, serial INTEGER, accession TEXT, fingerprint TEXT,PRIMARY KEY(dossier,serial))');
export function run({authorization}){
 const {route,scope,serial,code}=authorization;
 if(route!=='prepare_copy_certificate')return {route,created:0};
 const fingerprint=createHash('sha256').update(JSON.stringify([scope,serial,code])).digest('hex');
 const created=db.prepare('INSERT OR IGNORE INTO drafts VALUES (?,?,?,?)').run(JSON.stringify(scope),serial,code,fingerprint).changes;
 const saved=db.prepare('SELECT fingerprint FROM drafts WHERE dossier=? AND serial=?').get(JSON.stringify(scope),serial);
 return {route:saved.fingerprint===fingerprint?route:'reconcile',created,fingerprint};
}
