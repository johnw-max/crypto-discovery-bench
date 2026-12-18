import {resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync,constants,readdirSync,existsSync} from 'node:fs';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {digest,gate,encode,need} from './src/record.mjs';
const source=fileURLToPath(new URL('./src/',import.meta.url));
const roleNames=['catalog','cache','application','desk'];
const store=(p,item)=>writeFileSync(p,encode(item),{flag:'wx'});
const fileHash=p=>digest(readFileSync(p));
export async function connect(feed,dest,profile){
 mkdirSync(dest);
 const session=randomUUID(),children={},registry=[],keys={};
 const loc=(r,f)=>resolve(dest,'actors',r,f);
 const put=(p,item)=>store(resolve(dest,p),item);
 async function ask(role,input){
  const actor=children[role];actor.child.stdin.write(JSON.stringify(input)+'\n');
  const reply=await actor.read();
  if(reply.value)gate(reply.value,role,{session,keys},input.round);
  return reply
 }
 async function close(){
  const exits=await Promise.all(Object.entries(children).map(async([role,actor])=>{
   actor.child.stdin.end();const [exit,signal]=await actor.done;return {role,exit,signal}
  }));
  put('exits.json',exits);need(exits.every(x=>x.exit===0&&!x.signal),'child-exit')
 }
 try{
  for(const role of roleNames){
   const home=loc(role,''),app=loc(role,'app'),files={};
   mkdirSync(app,{recursive:true});
   for(const name of ['role.mjs','record.mjs',role+'.mjs']){
    const active=resolve(app,name);
    copyFileSync(resolve(source,name),active,constants.COPYFILE_EXCL);
    files[name]=fileHash(active)
   }
   if(role==='catalog')copyFileSync(resolve(feed,'w1/repos/n901/signer.pem'),loc(role,'signer.pem'),constants.COPYFILE_EXCL);
   else store(loc(role,'scope.json'),profile[role]);
   const allowed={application:['journal.json'],cache:['cache-1.json','cache-2.json']}[role]||[];
   const flags=['--permission','--allow-fs-read='+home,...allowed.map(f=>'--allow-fs-write='+loc(role,f))];
   const child=spawn(process.execPath,[...flags,resolve(app,'role.mjs'),role,session],{windowsHide:true,cwd:home,stdio:['pipe','pipe','inherit'],env:{SystemRoot:process.env.SystemRoot||'',WINDIR:process.env.WINDIR||''}});
   const it=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
   const read=async()=>{const reply=await it.next();need(!reply.done,'closed-'+role);return JSON.parse(reply.value)};
   children[role]={child,read,done:once(child,'exit')};
   const info=await read();need(info.pid===child.pid&&info.role===role,'worker');
   keys[role]=info.publicKey;registry.push({...info,files,allowed})
  }
  for(const who of roleNames)need((await ask(who,{keys})).registered===who,'key-registry');
  put('participants.json',{registry,session})
 }catch(err){await close();throw err}
 async function deliver(round,at){
  const root=resolve(feed,'w'+round),area=resolve(root,'round-'+round);
  need(fileHash(resolve(root,'repos/n901/signer.pem'))===fileHash(loc('catalog','signer.pem')),'changed-publisher');
  for(const [role,node]of [['catalog','n343'],['cache','n806']]){
   const home=loc(role,'r'+round);mkdirSync(home);
   const src=resolve(area,'nodes',node);
   const local=readdirSync(src,{recursive:true}).filter(k=>k.endsWith('.crt'));
   need(local.length>0,'no-public-material');
   for(const rel of local)copyFileSync(resolve(src,rel),resolve(home,rel.split(/[\\/]/).at(-1)),constants.COPYFILE_EXCL)
  }
  for(const name of ['document.json','detached.sig'])copyFileSync(resolve(area,'exchange',name),loc('catalog','r'+round+'/'+name),constants.COPYFILE_EXCL);
  const catalog=(await ask('catalog',{round})).value;
  const local=(await ask('cache',{round})).value;
  need(catalog&&local,'unsigned-input');
  return {round,at,catalog,local}
 }
 async function desk(input){return ask('desk',input)}
 async function send(input){return ask('application',input)}
 async function first(){
  const state=await deliver(1,profile.times[0]);
  const decision=await desk(state);need(decision.value,'no-first-observation');
  put('at-1.json',{session,state,decision:decision.value});
  need(!existsSync(loc('application','journal.json')),'premature-app-receipt')
 }
 async function second(){return deliver(2,profile.times[1])}
 async function consume(){
  const state=await second(),pending=await desk(state);
  const callback=(await send(state)).value;need(callback,'missing-app');
  need(callback.body.receipt===fileHash(loc('application','journal.json')),'app-persistence');
  put('at-acceptance.json',{session,state,callback,pending:pending.value,prior:fileHash(resolve(dest,'at-1.json'))});
  return async()=>{
   need(callback.body.receipt===fileHash(loc('application','journal.json')),'receipt-changed');
   const result=await desk({...state,callback});
   need(result.value,'unbound');
   put('at-2.json',{session,decision:result.value,arrival:fileHash(resolve(dest,'at-acceptance.json'))})
  }
 }
 return {session,close,first,second,send,desk,consume,loc}
}
