import {data,read,respond,hash} from './ink.mjs';
const {pins,packets,reader,named,day,slot,contract,minimum,asOf,cutoff}=data();
const seen=new Map(),conflicts=new Set(),refused=[],observed=[];
let repeats=0;
const approved=reader.id==='R42' && reader.published<reader.lockStart && reader.published<=asOf;
for(const item of packets){
 const {at,packet}=item,fmt=packet.body.id;
 const doc=read(packet,fmt,pins);
 if(doc.env!=='live'){refused.push([doc.ref,'non-production']);continue}
 if(!approved || !(fmt in reader.groups) || reader.groups[fmt]!==doc.group ||fmt!==doc.reader){refused.push([doc.ref,'reader']);continue}
 if(doc.day!==day||doc.slot!==slot||doc.contract!==contract||doc.issued>at||at>asOf||at>slot||at>cutoff){refused.push([doc.ref,'wrong interval']);continue}
 if(fmt==='A7' && (named.contract!==doc.contract||named.reader!==fmt||doc.issued<named.from||doc.issued>=named.end)){refused.push([doc.ref,'permit']);continue}
 if(!Number.isSafeInteger(doc.units)||doc.units<=0){conflicts.add(doc.ref);continue}
 const prior=seen.get(doc.ref);
 if(prior){
   if(prior.group!==doc.group || prior.units!==doc.units || prior.reader!==doc.reader)conflicts.add(doc.ref);
   else repeats++;
 }else seen.set(doc.ref,{ref:doc.ref,group:doc.group,reader:doc.reader,units:doc.units,seal:hash(packet)});
 observed.push({at,ref:doc.ref,seal:hash(packet)});
}
const unique=[...seen.values()].filter(r=>!conflicts.has(r.ref));
const net=unique.reduce((sum,r)=>sum+r.units,0);
respond({net,repeats,conflicts:[...conflicts].sort(),unique,observed,refused,eligible:approved&&!conflicts.size&&net>=minimum});
