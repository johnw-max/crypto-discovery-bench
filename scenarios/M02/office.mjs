import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync} from 'node:fs';
import {join} from 'node:path';
import {seal,open,requireFact,hash,digest} from './apps/seal.mjs';
export const read=p=>JSON.parse(readFileSync(p));
export const put=(p,x)=>writeFileSync(p,JSON.stringify(x,null,2)+'\n',{flag:'wx'});
export const fp=p=>digest(readFileSync(p));
export const apps={n765:'export',n760:'export',n732:'export',n544:'catalog',n567:'accept',n799:'post',n409:'preserve',n872:'restore'};
export function office(out){
 const pins={},privateKeys={},session=randomUUID(),installed={},source=join(import.meta.dirname,'apps');
 const policy=read(join(import.meta.dirname,'policy.json'));
 for(const id of [...Object.keys(apps),...Object.keys(policy.profiles),'metering','revenue','lab','field']){
    const kp=id==='A1'?generateKeyPairSync('rsa',{modulusLength:3072}):
       ['A2','B2'].includes(id)?generateKeyPairSync('ml-dsa-65'):generateKeyPairSync('ec',{namedCurve:'prime256v1'});
    pins[id]=kp.publicKey.export({type:'spki',format:'pem'});
    privateKeys[id]=kp.privateKey.export({type:'pkcs8',format:'pem'});
 }
 for(const [node,app] of Object.entries(apps)){
   const dir=join(out,'installed',node);mkdirSync(dir,{recursive:true});
   const names=['seal.mjs',app+'.mjs'];if(node==='n732')names.push('accept.mjs');
   for(const f of names)copyFileSync(join(source,f),join(dir,f));
   const pub=(id)=>{names.push(id+'.pem');writeFileSync(join(dir,id+'.pem'),pins[id])};
   const ids=Object.keys(policy.profiles).filter(k=>policy.profiles[k].exporter===node);
   if(!ids.length)pub(node);
   for(const k of ids)pub(k);
   if(node==='n544')for(const k of ['A1','A2','B1'])pub(k);
   if(node==='n872'||node==='n409')pub('A1');
   installed[node]=Object.fromEntries(names.map(f=>[f,fp(join(dir,f))]));
 }
 put(join(out,'enrollment.json'),{pins,installed,session,nodeVersion:process.version,runtime:fp(process.execPath)});
 const issue=(id,x)=>seal(id,privateKeys[id],{session,...x});
 function invoke(node,input,id=node){
   const dir=join(out,'installed',node),app=node==='n732'&&id===node?'accept':apps[node];
   for(const [f,h] of Object.entries(installed[node]))requireFact(fp(join(dir,f))===h,'installation drift');
   const needed={n544:['A1','A2','B1'],n567:['n544','metering','revenue'],n732:['n732','B2','lab','field'],n799:['n567','A2','B1'],n409:['n799','A1','A2','B1'],n872:['n409','A1','revenue']};
   const delivered=Object.fromEntries((needed[node]??[]).map(id=>[id,pins[id]]));
   const raw=spawnSync(process.execPath,['--no-warnings',app+'.mjs'],{cwd:dir,windowsHide:true,encoding:'utf8',timeout:12000,maxBuffer:4e6,
      input:JSON.stringify({session,node,identity:id,key:privateKeys[id],pins:delivered,input}),
      env:{WINDIR:process.env.WINDIR??'',SystemRoot:process.env.SystemRoot??''}});
   if(raw.status!==0)throw Error('task '+node+' '+String(raw.stderr||raw.error).slice(0,550));
   const event=JSON.parse(raw.stdout);
   const c=open(event.signed,id,pins);
   requireFact(event.pid===raw.pid&&c.session===session&&c.node===node&&c.inputHash===hash(input),'worker binding');
   return {...event,input};
 }
 return {pins,policy,session,invoke,issue,installed};
}
export function build(o,basis,out){
 const {profiles,scope,stamps}=o.policy,approvals={};
 const folder=join(out,'origin');mkdirSync(folder);
 for(const [id,permit] of Object.entries(scope)){
   approvals[id]=Object.fromEntries(permit.roles.map(who=>[who,o.issue(who,{permit})]));
 }
 const {B2,...publicProfiles}=profiles;
 const catalog=o.invoke('n544',{profiles:publicProfiles,scope:{A2:scope.A2}});
 put(join(folder,'n544.json'),catalog);
 const envelopes=[];
 for(const row of basis.input.entries){
   const [batch,cycle,id,count]=row;
   const {exporter,group}=profiles[id];
   const readings=count===null?null:Array.from({length:count},(_,i)=>({device:group+'-'+(i+1),cycle,seq:1,value:5+((i*37+cycle)%213)}));
   const event=o.invoke(exporter,{row,stamp:stamps[batch],readings},id);
   envelopes.push(event.signed);put(join(folder,id+'.json'),event);
 }
 const labCatalog=o.issue('n732',{answer:{profiles:{B2},scope:{B2:scope.B2},publicKeys:{B2:o.pins.B2}}});
 const lab=o.invoke('n732',{approvals:{B2:approvals.B2},catalog:labCatalog,envelopes:envelopes.filter(e=>e.body.id==='B2')});
 put(join(folder,'lab.json'),lab);
 const input={approvals:{A2:approvals.A2},catalog:catalog.signed,envelopes:envelopes.filter(e=>e.body.id!=='B2')};
 put(join(folder,'bundle.json'),input);
 return input;
}
export function settle(o,out,input,memo,n){
 const dir=join(out,'cycle-'+n);mkdirSync(dir);
 const intake=o.invoke('n567',input);put(join(dir,'n567.json'),intake);
 const envelopes=input.envelopes.filter(s=>s.body.content.answer.channel==='field');
 const posting=o.invoke('n799',{intake:intake.signed,envelopes,memo});put(join(dir,'n799.json'),posting);
 const retention=o.invoke('n409',{register:posting.signed,envelopes});put(join(dir,'n409.json'),retention);
 return retention.signed;
}
export function recover(o,out,archive,input){
 const filename=archive.body.content.answer.retained.find(x=>x.batch==='BT-090').file;
 const sample=read(join(out,'installed/n409',filename));
 const runs=[['A1',input,171],['BK-40',input.slice(0,1),94]];
 for(const [name,restored,elapsed] of runs){
   const unique=read(join(import.meta.dirname,'recovery-register.json'))[name];
   const control=o.issue('n409',{name,unique,sample:hash(sample)});
   const event=o.invoke('n872',{archive,sample,control,input:unique,restored,elapsed,approval:null});
   put(join(out,'recovery-'+name+'.json'),event);
 }
}
