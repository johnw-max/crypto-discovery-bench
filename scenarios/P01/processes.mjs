import {resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync,constants} from 'node:fs';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {digest,authenticated,encode,need,ref,minute,identity} from './src/protocol.mjs';
const appRoot=fileURLToPath(new URL('./src/',import.meta.url));
const policy=JSON.parse(readFileSync(new URL('./authority.json',import.meta.url)));
const roles={issuer:'issuer',publisher:'publisher',portal:'reader',desk:'reader',records:'records'};
const allowed={issuer:['originals'],publisher:['bulletins'],reader:['cache','pending','receipts'],records:['filings']};
export const store=(p,x)=>writeFileSync(p,encode(x),{flag:'wx'});
export const h=p=>digest(readFileSync(p));
const hand=(src,dst)=>copyFileSync(src,dst,constants.COPYFILE_EXCL);
export async function connect(feed,out){
 mkdirSync(out);const children={},keys={},registry=[],session=randomUUID();
 const path=(role,name)=>resolve(out,'actors',role,name);
 async function ask(role,msg){
  const worker=children[role];worker.child.stdin.write(JSON.stringify(msg)+'\n');
  const output=await worker.read();
  if(output.value)for(const e of [output.value].flat())authenticated(e,role,{session,keys},msg.round);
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
   store(path(role,'authority.json'),policy);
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
  for(const key of Object.keys(roles))need((await ask(key,{keys})).registered===key,'registration');
  store(resolve(out,'participants.json'),{session,registry})
 }catch(err){await stop();throw err}
 function install(round){
  const channel=resolve(feed,'w'+round),base=resolve(channel,'round-'+round),folder='r'+round+'/';
  const agenda=JSON.parse(readFileSync(resolve(channel,'business.json')));
  need(agenda.day===policy.day,'calendar');
  for(const role of Object.keys(roles))mkdirSync(path(role,folder));
  for(const [who,name]of [['issuer','permit-copy'],['publisher','desk-rules'],['desk','desk-rules'],['portal','desk-rules']]){
   hand(resolve(base,'transactions',name+'.json'),path(who,folder+'transaction.json'));
   hand(resolve(base,'nodes','svc-'+name,'unit/signer.pem'),path(who,folder+'signer.pem'))
  }
  hand(resolve(channel,'repos/n320/signer.pem'),path('publisher',folder+'source.pem'));
  for(const f of ['document.json','detached.sig'])hand(resolve(base,'exchange',f),path('publisher',folder+f));
  return agenda
 }
 async function collect(round){
  const agenda=install(round);
  const bulletin=await call('publisher',{round}),issues=[],updates={},lookups=[];
  for(const issue of agenda.issues){
   need(issue.issued===null||minute(issue.issued)<=minute(agenda.at),'future-issue');
   issues.push(await call('issuer',{round,issue}))
  }
  let last=-1;
  for(const request of agenda.requests){
   need(minute(request.at)>last&&minute(request.at)<=minute(agenda.at),'time-order');last=minute(request.at);
   const who=request.desk;
   need(['portal','desk'].includes(who),'reader');
   if(!updates[who])updates[who]=await call(who,{round,op:'stage',bulletin});
   const key=ref(identity(request));
   const permit=JSON.parse(readFileSync(path('issuer','originals/'+key+'.json')));
   const slip=await call(who,{round,op:'inspect',permit,request});
   lookups.push({permit,slip})
  }
  return {round,bulletin,issues,updates,lookups}
 }
 async function reconcile({round,bulletin,updates,lookups}){
  const inventory=[];
  for(const {permit,slip}of lookups){
   const who=slip.body.request.desk;
   const held=JSON.parse(readFileSync(path(who,'receipts/'+ref(slip)+'.json')));
   need(ref(held)===ref(slip),'receipt-changed');
   inventory.push(await call('records',{round,bulletin,permit,slip:held,update:updates[who]}))
  }
  return inventory
 }
 return {session,call,ask,collect,reconcile,install,path,stop}
}
