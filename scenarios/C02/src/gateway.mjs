import {createInterface} from 'node:readline';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {randomUUID} from 'node:crypto';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {digest,encode,need,verify} from './protocol.mjs';
const code=fileURLToPath(new URL('.',import.meta.url));
export const roles=['wrap','authority','reader','tenant','docket'];
export async function launch(work,pins){
 const session=randomUUID(),actors={},keys={publisher:pins.publisher},registry=[];
 const root=resolve(work);
 const folder=role=>resolve(root,role);
 async function shutdown(){
  const exits=await Promise.all(Object.values(actors).map(async actor=>{
   actor.child.stdin.end();
   const [exit,signal]=await actor.done;
   need(exit===0&&!signal,'actor-failed');return {role:actor.role,exit};
  }));
  return exits
 }
 try{
  for(const role of roles){
   const home=folder(role);mkdirSync(home,{recursive:true});
   const app=resolve(home,'app');mkdirSync(app);
   mkdirSync(resolve(app,'roles'));
   const files=['protocol.mjs','role.mjs','roles/'+role+'.mjs'];
   const installation={};
   for(const name of files){
    const bytes=readFileSync(resolve(code,name));
    const p=resolve(app,name);writeFileSync(p,bytes,{flag:'wx'});
    installation[name]=digest(readFileSync(p))
   }
   const args=['--permission','--allow-fs-read='+home];
   const writes={wrap:'staged.bin',reader:'offer.bin',tenant:'receipt-content.json'};
   if(writes[role])args.push('--allow-fs-write='+resolve(home,writes[role]));
   args.push(resolve(app,'role.mjs'),role,session);
   const child=spawn(process.execPath,args,{cwd:home,stdio:['pipe','pipe','inherit'],windowsHide:true,
     env:{SystemRoot:process.env.SystemRoot||'',WINDIR:process.env.WINDIR||''}});
   const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
   const read=async()=>{const line=await lines.next();need(!line.done,'child-exit-'+role);return JSON.parse(line.value)};
   actors[role]={role,child,done:once(child,'exit'),read};
   const info=await read();
   need(info.pid===child.pid&&info.role===role,'unexpected-launch');
   registry.push({...info,installation,writeTarget:writes[role]||null});
   keys[role]=info.publicKey;
   if(info.transport)keys[role==='reader'?'readKey':'tenantKey']=info.transport
  }
  async function ask(role,request){
   const actor=actors[role];
   actor.child.stdin.write(JSON.stringify(request)+'\n');
   const result=await actor.read();
   if(result.value)verify(result.value,keys[role],role,session);
   return result
  }
  for(const role of roles)need((await ask(role,{register:keys})).registered===role,'bad-registration');
  return {session,registry,keys,ask,folder,shutdown}
 }catch(err){await shutdown().catch(()=>{});throw err}
}
