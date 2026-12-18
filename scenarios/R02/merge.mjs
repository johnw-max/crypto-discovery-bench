import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual as same} from 'node:util';
function minute(text){
 const m=/^(\d{1,2}) (\d\d):(\d\d)$/.exec(text);
 return m&&+m[2]<24&&+m[3]<60?+m[1]*1440+60*m[2]+Number(m[3]):null
}
export function run({local,other,collation,start}){
 if(local.state!=='accepted-offline')return {state:'bad-tape'};
 const db=new DatabaseSync('arrival.db');
 try{
  db.exec('CREATE TABLE IF NOT EXISTS wins(serial TEXT PRIMARY KEY,sale TEXT,paid INTEGER,venue TEXT)');
  const retained=Object.fromEntries(db.prepare('select serial,sale from wins').all().map(x=>[x.serial,x.sale]));
  if(!same(retained,start))return {state:'check-opening'};
  const rows=[...local.local.map(r=>({...r,arrived:other.at})),...other.competing];
  if(!collation.loadAccepted||!same(rows,collation.rows))return {state:'missing-file'};
  const visits=new Map(), extra=[], additions=[];
  for(const row of rows){
   const k=JSON.stringify([row.store,row.sale]);
   if(visits.has(k)&&!same(visits.get(k),row))return {state:'conflict'};
   visits.set(k,row);
  }
  const batch=[...visits.values()];
  if(!local.preview&&batch.some(r=>minute(r.arrived)===null))return {state:'unknown-time'};
  batch.sort((a,b)=>minute(a.arrived)-minute(b.arrived));
  for(const item of batch){
   const {store,sale,cents,serial,arrived}=item;
   if(!Number.isSafeInteger(cents)||cents<=0)return {state:'invalid-sum'};
   if(!retained[serial]){
    if(batch.some(r=>r!==item&&r.serial===serial&&minute(r.arrived)===minute(arrived)))return {state:'tie'};
    retained[serial]=sale; additions.push(item);
   }else if(retained[serial]!==sale) extra.push({serial,store,cents,extraSale:sale});
   else {
    const winner=db.prepare('select paid,venue from wins where serial=?').get(serial);
    if(winner&&(winner.paid!==cents||winner.venue!==store))return {state:'conflict'};
   }
  }
  let total=0;
  db.exec('BEGIN');
  for(const row of additions){
   if(!local.preview)db.prepare('insert into wins values(?,?,?,?)').run(row.serial,row.sale,row.cents,row.store);
   total+=row.cents;
  }
  db.exec('COMMIT');
  return {state:'sorted',retained,extra,total,preview:local.preview};
 }finally{db.close()}
}
