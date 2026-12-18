import {createHash} from 'node:crypto';
export function run({issued}){
 const editions=new Map();
 for(const ticket of issued.editions){
  const number=JSON.stringify(ticket.slice(0,4));
  if(!editions.has(number))editions.set(number,new Set());
  editions.get(number).add(ticket[4]);
 }
 const rows=issued.requests.map(([id,day,line,train,code,version,depart])=>{
  const match=editions.get(JSON.stringify([day,line,train,code]));
  const latest=match&&match.size>0?Math.max(...match):null;
  return {id,line,ticket:[day,line,train,code,version],depart,
          state:!match?.has(version)?'unknown':version===latest?'current':'old'};
 });
 return {rows,register:createHash('sha256').update(JSON.stringify(issued.editions)).digest('hex')};
}
