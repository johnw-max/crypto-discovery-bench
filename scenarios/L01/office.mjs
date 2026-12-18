import {spawnSync} from 'node:child_process';
import {mkdirSync,copyFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {endorse,hash} from './apps/marks.mjs';
import {get,put,fp} from './evidence.mjs';
const jobs={
 'n572-agent':[['mandate.mjs'],[],['agency']],
 'n572-issue':[['issue.mjs'],['agency','issuer'],['issuer']],
 'n919-river':[['counter.mjs'],['issuer','river','clerk'],['river','clerk']],
 'n919-sea':[['counter.mjs'],['issuer','sea','clerk'],['sea','clerk']],
 'n485':[['counter.mjs'],['issuer','practice','clerk'],['practice','clerk']],
 'n355':[['validate.mjs','registry.py'],['issuer','clerk','river','sea','practice'],[]],
 'n675':[['archive.mjs'],['issuer','river','sea','clerk'],[]]
};
export function office(root,python){
 const keys={},secrets={},installed={};
 for(const user of ['agency','issuer','river','sea','practice','clerk']){
   const {publicKey,privateKey}=generateKeyPairSync(['issuer','sea'].includes(user)?'rsa':'ec',
      ['issuer','sea'].includes(user)?{modulusLength:2048}:{namedCurve:'prime256v1'});
   keys[user]=publicKey.export({type:'spki',format:'pem'});
   secrets[user]=privateKey.export({type:'pkcs8',format:'pem'});
 }
 for(const [role,[files,pins]] of Object.entries(jobs)){
   const dir=join(root,'apps',role);mkdirSync(dir,{recursive:true});installed[role]={};
   for(const name of [...files,'marks.mjs']){
      const source=join(import.meta.dirname,'apps',name),dest=join(dir,name);
      copyFileSync(source,dest);eq(fp(dest),fp(source));installed[role][name]=fp(dest);
   }
   for(const name of pins){
      const filename=name+'.pem';writeFileSync(join(dir,filename),keys[name],{flag:'wx'});
      installed[role][filename]=fp(join(dir,filename));
   }
 }
 put(join(root,'installation.json'),{keys,installed,node:fp(process.execPath),python:fp(python)});
 function call(role,app,input){
   const [files,,signers]=jobs[role];ok(files.includes(app));
   const path=join(root,'apps',role);
   for(const [p,h] of Object.entries(installed[role]))eq(fp(join(path,p)),h);
   const payload={...input};
   if(signers.length){
     payload.secrets=Object.fromEntries(signers.map(k=>[k,secrets[k]]));
   }
   const py=app.endsWith('.py');
   const r=spawnSync(py?python:process.execPath,py?['-I','-B','-X','utf8',app]:[app],{
     cwd:path,windowsHide:true,encoding:'utf8',timeout:12000,input:JSON.stringify(payload),
     env:{SystemRoot:process.env.SystemRoot??'',WINDIR:process.env.WINDIR??''}});
   if(r.status!==0)throw Error(role+' '+String(r.stderr||r.error));
   const result=JSON.parse(r.stdout);eq(result.pid,r.pid);
   return {role,app,input,...result};
 }
 function preserve(name,list){return endorse(name,{digest:hash(list)},secrets[name])}
 return {call,preserve,installed};
}
export function closeWindow(root,o,frame,n){
 const path=join(root,'window-'+n);mkdirSync(path);put(join(path,'frame.json'),frame);
 const run=(role,app,input,tag=role)=>{
   const result=o.call(role,app,input);put(join(path,tag+'.json'),result);return result.value;
 };
 const {page,times,receipts,until}=frame;
 const mandate=run('n572-agent','mandate.mjs',{page,times});
 const documents=run('n572-issue','issue.mjs',{page,mandate});
 const packets=[],cards={};
 for(const carrier of ['river','sea']){
    const issues=documents.filter(x=>x.body.thing.doc.carrier===carrier);
    const rows=receipts.filter(row=>row[1]===carrier&&row[6]==='desk');
    const signed=run('n919-'+carrier,'counter.mjs',{carrier,rows,documents:issues,trial:false});
    for(const receipt of signed)packets.push({counter:carrier,receipt});
    const card=o.preserve(carrier,{issues,receipts:signed});
    cards[carrier]=run('n675','archive.mjs',{action:'preserve',carrier,documents:issues,receipts:signed,card},'hold-'+carrier);
 }
 const practice=receipts.filter(row=>row[6]==='lab');
 if(practice.length){
   const signed=run('n485','counter.mjs',{carrier:'river',rows:practice,documents:documents.filter(x=>x.body.thing.doc.carrier==='river'),trial:true});
   for(const receipt of signed)packets.push({counter:'practice',receipt});
 }
 const checked=run('n355','validate.mjs',{documents,packets,until},'verify');
 const ledger=run('n355','registry.py',checked,'register');
 if(frame.native)for(const x of ledger.records){
   eq(frame.receiver.shipments[x.carrier][x.bill],{edition:x.edition,formal_take_at:x.formal,document_index:x.index});
   eq(frame.archive.byCarrier[x.carrier][x.bill],{edition:x.edition,formalAt:x.formal});
   eq(frame.archive.hold.some(([c,b])=>c===x.carrier&&b===x.bill),!x.formal);
 }
 if(n===2)for(const carrier of ['river','sea']){
    const card=get(join(root,'window-1','hold-'+carrier+'.json')).value.address;
    run('n675','archive.mjs',{action:'read',carrier,card},'history-'+carrier);
 }
 put(join(path,'close.json'),{anchor:frame.anchor,verified:hash(checked),registered:hash(ledger),cards,until});
}
