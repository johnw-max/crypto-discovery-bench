import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync('shelf.db');
db.exec('CREATE TABLE IF NOT EXISTS bookings(item TEXT PRIMARY KEY, code TEXT,serial INTEGER,desk TEXT);CREATE TABLE IF NOT EXISTS movements(reference TEXT PRIMARY KEY,doc TEXT,desk TEXT)');
export function run({approval}){
 const {booking:x,route,ref}=approval;
 if(x.previous)db.prepare('INSERT OR IGNORE INTO bookings VALUES(?,?,?,?)').run(...x.previous);
 let changed=0;
 db.exec('BEGIN IMMEDIATE');
 if(route==='reserve')changed=db.prepare('INSERT OR IGNORE INTO bookings VALUES(?,?,?,?)').run(x.item,x.pass,x.serial,x.destination).changes;
 if(route==='replace_reservation'&&!db.prepare('SELECT 1 FROM movements WHERE reference=?').get(ref)){
   changed=db.prepare('UPDATE bookings SET serial=?,desk=? WHERE item=? AND code=? AND serial=? AND desk=?').run(x.serial,x.destination,...x.previous).changes;
   if(changed)db.prepare('INSERT INTO movements VALUES(?,?,?)').run(ref,x.ref,x.destination);
 }
 db.exec('COMMIT');
 return {changed,active:db.prepare('SELECT * FROM bookings WHERE item=?').get(x.item)??null};
}
