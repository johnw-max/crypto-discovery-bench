import {resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync,constants} from 'node:fs';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {digest,authenticated,encode,need,ref} from './src/protocol.mjs';
const appRoot=fileURLToPath(new URL('./src/',import.meta.url));
const policy=JSON.parse(readFileSync(new URL('./policy.json',import.meta.url)));
const appraisalRoles=['guild1','guild2'];
const roles={guild1:'appraiser',guild2:'appraiser',intake:'intake',preserve:'preserve',warehouse:'clearance',ledger:'clearance',review:'review',copy:'copy'};
const allowed={appraiser:['originals'],intake:['inbox'],preserve:['storage','custody'],clearance:['inquiries'],review:['dockets','appeals'],copy:['received','receipts']};
export const store=(p,x)=>writeFileSync(p,encode(x),{flag:'wx'});
export const h=p=>digest(readFileSync(p));
const hand=(src,dst)=>copyFileSync(src,dst,constants.COPYFILE_EXCL);
export async function connect(feed,out){
 mkdirSync(out);const children={},keys={},registry=[],session=randomUUID();
 const path=(role,name)=>resolve(out,'actors',role,name);
 async function ask(role,msg){
  const worker=children[role];worker.child.stdin.write(JSON.stringify(msg)+'\n');
  const output=await worker.read();
  if(output.value&&appraisalRoles.indexOf(role)<0)for(const e of [output.value].flat())authenticated(e,role,{session,keys},msg.round);
  return output
 }
 async function call(role,msg){
  const answer=await ask(role,msg);need(answer.value,answer.refused);
  return answer.value
 }
 async function stop(){
  const exits=await Promise.all(Object.entries(children).map(async([role,k])=>{
   k.child.stdin.end();const [exit,signal]=await k.done;return {role,exit,signal}
  }));
  store(resolve(out,'exits.json'),exits);need(exits.every(x=>x.exit===0&&!x.signal),'worker-exit')
 }
 try{
  for(const [role,app]of Object.entries(roles)){
   const files={},home=path(role,''),module=path(role,'app');
   mkdirSync(module,{recursive:true});
   for(const name of ['protocol.mjs','role.mjs',app+'.mjs']){
    const dest=resolve(module,name);hand(resolve(appRoot,name),dest);files[name]=h(dest)
   }
   store(path(role,'policy.json'),policy);
   const writes=allowed[app]||[];
   const flags=['--permission','--allow-fs-read='+home];
   for(const dir of writes){mkdirSync(path(role,dir));flags.push('--allow-fs-write='+path(role,dir))}
   const child=spawn(process.execPath,[...flags,resolve(module,'role.mjs'),role,app,session],{windowsHide:true,cwd:home,stdio:['pipe','pipe','inherit'],env:{SystemRoot:process.env.SystemRoot||'',WINDIR:process.env.WINDIR||''}});
   const it=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
   const read=async()=>{const line=await it.next();need(!line.done,'child-'+role);return JSON.parse(line.value)};
   children[role]={child,read,done:once(child,'exit')};
   const details=await read();need(details.pid===child.pid&&details.role===role,'wrong-process');
   registry.push({...details,files,writes,app});keys[role]=details.publicKey
  }
  const peers={guild1:[],guild2:[],intake:['guild1','guild2'],preserve:[],warehouse:['intake','preserve'],ledger:['intake','preserve'],review:['intake','preserve','warehouse','ledger','guild1','guild2'],copy:['preserve','review']};
  for(const key of Object.keys(roles)){
   const local=Object.fromEntries([key,...peers[key]].map(item=>[item,keys[item]]));
   need((await ask(key,{keys:local})).registered===key,'registration')
  }
  store(resolve(out,'participants.json'),{session,registry})
 }catch(err){await stop();throw err}
 async function collect(round){
  const group=resolve(feed,'w'+round),folder=resolve(group,'round-'+round),prefix='r'+round+'/';
  const request=JSON.parse(readFileSync(resolve(group,'business.json')));
  const duty='guild'+request.edition;
  for(const who of Object.keys(roles))mkdirSync(path(who,prefix));
  hand(resolve(group,'business.json'),path(duty,prefix+'instruction.json'));
  for(const [role,letter]of [['preserve','custody'],['warehouse','desk-policy'],['ledger','desk-policy']]){
   hand(resolve(folder,'transactions',letter+'.json'),path(role,prefix+'transaction.json'));
   hand(resolve(folder,'nodes','svc-'+letter,'unit/signer.pem'),path(role,prefix+'signer.pem'))
  }
  hand(resolve(group,'repos/n358/signer.pem'),path('intake',prefix+'signer.pem'));
  for(const f of ['document.json','detached.sig'])hand(resolve(folder,'exchange',f),path('intake',prefix+f));
  if(round===1)hand(resolve(group,'target.dat'),path('preserve',prefix+'target.dat'));
  const custody=await call('preserve',{round});
  const report=await call(duty,{round});
  const intake=await call('intake',{round,day:request.day,report});
  const replies={};
  for(const role of ['warehouse','ledger'])replies[role]=await call(role,{round,intake,custody});
  return {round,custody,report,intake,replies}
 }
 async function reconcile(packet){return call('review',{...packet,op:'review'})}
 async function copy(packet,dockets){
  const after=resolve(feed,'after'),round=packet.round;
  for(const name of ['review','copy'])hand(resolve(after,'appeal.json'),path(name,'appeal.json'));
  hand(resolve(after,'amendment.csv'),path('copy','amendment.csv'));
  const roster=readFileSync(resolve(after,'amendment.csv'),'utf8').trim().split(/\r?\n/).slice(1).filter(row=>row.startsWith('Appeal File Copying,'));
  need(roster.length===1,'copy-role');
  const seats=roster[0].split(',')[1].split(';');
  need(seats.length===2&&seats[0]!==seats[1],'invalid-seats');
  store(path('copy','seat.json'),{office:seats[0],assignment:'copy',register:h(resolve(after,'amendment.csv'))});
  const custody=packet.custody;
  const bundle=await call('review',{op:'assemble',round,custody});
  mkdirSync(path('copy','drop'));
  for(const name of ['case-index.json','target.dat'])hand(path('preserve','storage/'+name),path('copy','drop/'+name));
  const receipt=await call('copy',{round,custody,bundle,dockets});
  return {bundle,receipt}
 }
 return {session,call,ask,collect,reconcile,copy,path,stop}
}
