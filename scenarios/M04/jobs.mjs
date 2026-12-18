import {spawnSync} from 'node:child_process';
import {mkdirSync,copyFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {pair,issue,hash} from './apps/ink.mjs';
import {fp,put,get} from './native.mjs';
const installation={n514:['ink.mjs','accept.mjs'],n262:['ink.mjs','submit.mjs','match.mjs','book.py'],
 n531:['ink.mjs','verify.mjs','archive.py'],n339:['ink.mjs','projection.mjs','preview.py']};
export function create(out,python){
 const keys={},pins={},apps={};
 for(const id of ['A6','A7','M2','M3','B8','BAY']){
   const k=pair(id);pins[id]=k.public;keys[id]=k.secret;
 }
 for(const [node,files] of Object.entries(installation)){
   const dir=join(out,'apps',node);mkdirSync(dir,{recursive:true});apps[node]={};
   for(const file of files){
     const src=join(import.meta.dirname,'apps',file),dest=join(dir,file);
     copyFileSync(src,dest);eq(fp(src),fp(dest));apps[node][file]=fp(src);
   }
   const allowed={n514:['A7','M2','M3'],n262:['B8','BAY'],n531:['A6','M2','A7','B8','BAY'],n339:['A7']}[node];
   for(const label of allowed){
     const p=join(dir,label+'.pem');writeFileSync(p,pins[label]);apps[node][label+'.pem']=fp(p);
   }
 }
 put(join(out,'install.json'),{pins,apps,node:fp(process.execPath),python:fp(python)});
 function call(node,app,input){
   const dir=join(out,'apps',node);
   for(const [f,h] of Object.entries(apps[node]))eq(fp(join(dir,f)),h,'application drift');
   ok(installation[node].includes(app));
   const py=app.endsWith('.py'),data=app==='submit.mjs'?{...input,privateKey:keys.B8}:input;
   const raw=spawnSync(py?python:process.execPath,py?['-I','-B','-X','utf8',app]:[app],{
      input:JSON.stringify(data),encoding:'utf8',cwd:dir,timeout:12000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot??'',WINDIR:process.env.WINDIR??''}});
   if(raw.status!==0)throw Error(app+' '+String(raw.stderr||raw.error).slice(-800));
   const value=JSON.parse(raw.stdout);eq(raw.pid,value.pid);
   return {node,app,input,...value};
 }
 function folder(name){
   const path=join(out,name);mkdirSync(path);
   return (node,app,data,label=node+'-'+app.split('.')[0])=>{
     const task=call(node,app,data);put(join(path,label+'.json'),task);return task.result;
   };
 }
 const sign=(id,data)=>issue(id,keys[id],data);
 const select=(...names)=>Object.fromEntries(names.map(name=>[name,pins[name]]));
 return {call,sign,folder,apps,select,cache:new Map()};
}
export function slot(out,ops,b,frame,n){
 const {policy:p}=b,{day,contract,reader,named}=p;
 const {slot,at,items,context}=frame;
 const name='step-'+n,run=ops.folder(name);
 put(join(out,name,'frame.json'),frame);
 const packets=items.map(r=>{
   if(!ops.cache.has(r.fingerprint)){
     const doc={ref:r.ref,env:r.domain,day,contract,slot,reader:r.reader,group:r.reader.startsWith('A')?'PINE':'LOAM',units:r.units,issued:r.at};
     ops.cache.set(r.fingerprint,ops.sign(r.reader,doc));
   }
   return {at:r.at,packet:ops.cache.get(r.fingerprint)};
 });
 const fields={day,slot,contract,minimum:context.minimum,asOf:at};
 const intake=run('n514','accept.mjs',{...fields,pins:ops.select('A7','M2','M3'),packets,reader,named,cutoff:p.bidAt<at?p.bidAt:at});
 let bid=null;
 if(context.offers.length){
   eq(context.offers.length,1);
   const {slot,id,units,contract}=context.offers[0];
   bid=run('n262','submit.mjs',{...fields,request:{slot,id,units,contract,at:p.bidAt},intake});
 }
 const replies=context.ledger?.map(row=>ops.sign('BAY',{day,at:p.awardAt,env:'live',...row}))??null;
 const decision=run('n262','match.mjs',{...fields,intake,bid,replies,registered:context.offers[0]?.receipt??null,pins:ops.select('B8','BAY')});
 if(decision.award)eq(decision.award.receipt,context.offers[0].receipt);
 if(frame.close){
    eq(intake.net,frame.close.usableUnits);eq(intake.repeats,frame.close.repeats);
    eq(decision.award?[decision.award.offer]:[],frame.close.confirmedOffers);
 }
 run('n262','book.py',{decision,intake,anchor:frame.anchor,checkpoint:n===2});
 if(at>=p.display.at){
   const packet=packets.find(x=>x.packet.body.id==='A7')?.packet;
   const projection=run('n339','projection.mjs',{packet,pins:ops.select('A7'),day,slot,display:p.display});
   if(projection.available)run('n339','preview.py',{...projection,asOf:at,net:intake.net});
 }
}
export function recovery(out,ops,b){
 const run=ops.folder('archive');
 const from=join(out,'apps/n262/archive.db'),to=join(out,'apps/n531/archive.db');
 copyFileSync(from,to);eq(fp(from),fp(to));
 const getResult=f=>get(join(out,'step-2',f+'.json'));
 const {awards,index}=getResult('n262-book').result.after;
 const {bid,replies}=getResult('n262-match').input;
 const samples=getResult('n514-accept').input.packets;
 const comparator=ops.sign('A6',{reader:'A6',ref:'format-only',purpose:'synthetic comparison'});
 const source=Object.fromEntries(samples.map(x=>[x.packet.body.id,x.packet]));source.A6=comparator;
 for(const [i,[at,snapshot,identity,elapsed]] of b.policy.drills.entries()){
   const proof=run('n531','verify.mjs',{probe:source[identity],bid,reply:replies[0],identity,snapshot,
      pins:ops.select('A6','M2','A7','B8','BAY'),baseline:awards[0]},identity+'-identity');
   const readIndex=b.policy.archiveReadOrder[i].map(ref=>[...index.find(r=>r[2]===ref)]);
   // Reconstruct the duplicate in the exercise material; its identity is a synthetic choice.

   run('n531','archive.py',{at,proof,checkpoint:fp(to),awards,index:readIndex,elapsed,limit:b.policy.limit},identity+'-comparison');
 }
 const later=b.policy.further;
 put(join(out,'archive/later-record.json'),ops.sign('BAY',{...later,day:b.policy.day,env:'live'}));
}
