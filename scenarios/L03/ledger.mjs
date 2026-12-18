import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
export function run({book,network,fares,cycle}){
 const db=new DatabaseSync('boardings.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS log(ridekey TEXT PRIMARY KEY,service TEXT,site TEXT,observation TEXT,entry TEXT,firstseen INTEGER);CREATE TABLE IF NOT EXISTS marks(site TEXT,cycle INTEGER,through TEXT,PRIMARY KEY(site,cycle))');
  db.exec('BEGIN');
  for(const [site,cutoff] of Object.entries(book.watermarks)){
   const previous=db.prepare('select max(through) AS known from marks where site=?').get(site);
   if(previous.known&&previous.known>cutoff)return {issue:'clock-regression'};
   db.prepare('insert into marks values(?,?,?)').run(site,cycle,cutoff);
  }
  for(const row of book.entries){
   const {ticket,station,id,book:side,ride_key}=row;
   if(createHash('sha256').update(JSON.stringify([...ticket,station,id,side])).digest('hex')!==ride_key)return {issue:'digest'};
   db.prepare('insert or ignore into log values(?,?,?,?,?,?)').run(ride_key,JSON.stringify(ticket),station,id,side,cycle);
  }
  const rows=fares.rows.map(item=>{
   const sites=network.routes[item.line];
   if(!sites?.length||item.state==='unknown')return {...item,available:false};
   const behind=sites.filter(s=>(book.watermarks[s]??'')<item.depart);
   const accepted=db.prepare('select site,observation,ridekey from log where service=? and entry=? order by observation,site').all(JSON.stringify(item.ticket),'desk').filter(row=>sites.includes(row.site));
   return {...item,available:true,behind,accepted};
  });
  db.exec('COMMIT');return {rows};
 }finally{db.close()}
}
