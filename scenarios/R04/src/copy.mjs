import {readFileSync} from 'node:fs';
import {authenticated,need,ref,same,digest,journal,immutable,caseIndex} from './protocol.mjs';
export function handle({round,custody,bundle,dockets},ctx){
 const original=authenticated(custody,'preserve',ctx,round);
 const packet=authenticated(bundle,'review',ctx,round),order=JSON.parse(readFileSync('appeal.json'));
 const roles=readFileSync('amendment.csv','utf8').trim().split(/\r?\n/).slice(1).filter(x=>x.startsWith('Appeal File Copying,'));
 need(roles.length===1,'unmapped-copy-room');
 const [destination]=roles[0].split(',')[1].split(';');
 const station=JSON.parse(readFileSync('seat.json'));
 need(destination===station.office&&station.assignment===packet.room&&station.register===digest(readFileSync('amendment.csv')),'different-station');
 need(packet.room==='copy'&&order.room===packet.room&&order.appeal===packet.id&&packet.day===order.day,'wrong-appeal');
 need(same(original.file,{case:order.case,object:order.object,photo:order.photo}),'wrong-case');
 const parts=dockets.map((x,i)=>authenticated(x,'review',ctx,i+1));
 need(parts.length===round&&same(parts.map(ref),packet.decisions),'incomplete-docket');
 need(parts.every(x=>x.index===original.index&&x.target===original.target),'wrong-preservation');
 need(same(parts.filter(x=>x.admissible).map(x=>x.item.report),packet.attachments),'unverified-inclusion');
 const index=readFileSync('drop/case-index.json'),target=readFileSync('drop/target.dat');
 need(caseIndex(original.file).equals(index)&&digest(index)===original.index&&original.index===packet.index,'substituted-case');
 need(digest(target)===original.target&&packet.target===original.target,'substituted-image');
 const copy={room:packet.room,id:packet.id,index:packet.index,attachments:packet.attachments};
 immutable('received/index.json',index);immutable('received/target.dat',target);
 immutable('received/appeal.json',Buffer.from(JSON.stringify(copy)));
 return journal('receipts',ctx.sign({round,day:packet.day,destination,assignment:ref(station),copy,bundle:ref(bundle),target:digest(readFileSync('received/target.dat')),index:digest(readFileSync('received/index.json')),manifest:digest(readFileSync('received/appeal.json'))}))
}
