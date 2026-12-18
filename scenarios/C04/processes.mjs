import {resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync,constants} from 'node:fs';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {digest,authenticated,encode,need} from './src/protocol.mjs';
const appRoot=fileURLToPath(new URL('./src/',import.meta.url));
const desks=JSON.parse(readFileSync(new URL('./profile.json',import.meta.url)));
const roles={edge:'edge',bridge:'bridge',register:'register',first:'recipient',second:'recipient',island:'recipient',reconcile:'reconcile'};
const allowed={edge:['prepared'],bridge:['notices'],recipient:['vault','returns']};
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
   if(app==='recipient')store(path(role,'office.json'),desks[role]);
   if(app==='reconcile')store(path(role,'directory.json'),desks);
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
 async function prepare(round){
  const channel=resolve(feed,'w'+round),base=resolve(channel,'round-'+round);
  const folder='r'+round+'/';
  for(const key of Object.keys(roles))mkdirSync(path(key,folder));
  hand(resolve(channel,'repos/n975/signer.pem'),path('edge',folder+'signer.pem'));
  for(const f of ['document.json','detached.sig'])hand(resolve(base,'exchange',f),path('edge',folder+f));
  for(const [owner,name]of [['bridge','shore-routes'],['register','dispatch-book']]){
   hand(resolve(base,'transactions',name+'.json'),path(owner,folder+'transaction.json'));
   hand(resolve(base,'nodes','svc-'+name,'unit/signer.pem'),path(owner,folder+'signer.pem'))
  }
  const tasks=[];
  for(const edge of await call('edge',{round})){
   const name=edge.body.id+'.csv';
   hand(path('edge','prepared/'+name),path('bridge',folder+name));
   const route=await call('bridge',{round,edge});
   const outbound=await call('register',{round,edge,route});
   const destinations=Object.entries(desks).filter(([_,d])=>d.region===edge.body.region&&d.terminal===edge.body.terminal&&d.tenant===route.body.tenant&&d.queue===route.body.queue);
   need(destinations.length===1,'no-recipient');
   tasks.push({round,edge,route,outbound,target:destinations[0][0]})
  }
  return tasks
 }
 function forward(task,who=task.target,bytes=null){
  const {edge,outbound,round}=task;
  need(outbound.body.mode!=='pending','outstanding');
  const id=edge.body.id;
  const source=outbound.body.mode==='send'?path('bridge','r'+round+'/'+id+'.csv'):path('bridge','notices/'+id+'.json');
  const file=path(who,'r'+round+'/'+id+'.bin');
  if(bytes)writeFileSync(file,bytes,{flag:'wx'});else hand(source,file)
 }
 async function collect(round){
  const transfers=[];
  for(const item of await prepare(round)){
   const before=await call('reconcile',item);
   forward(item);
   const slip=await call(item.target,item);
   transfers.push({...item,before,slip})
  }
  return transfers
 }
 async function reconcile(transfers){
  const result=[];
  for(const task of transfers)result.push(await call('reconcile',task));
  return result
 }
 return {session,prepare,collect,forward,reconcile,call,ask,stop,path}
}
