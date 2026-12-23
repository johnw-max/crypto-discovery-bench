import {realpathSync,mkdirSync,readdirSync,existsSync} from 'node:fs';
import {resolve,join,isAbsolute,relative,sep} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';

import {read,fp,put,load,binding,detached} from './evidence.mjs';
import {authorization,deskOps,history,processWindow} from './desks.mjs';

let commands;
async function confirmWindow(word){
 if(!commands){
  const stream=createInterface({input:process.stdin,crlfDelay:Infinity});
  commands={stream,lines:stream[Symbol.asyncIterator]()};
 }
 console.log('Enter '+word+' to continue.');
 const {value,done}=await commands.lines.next();
 if(done||value.trim()!==word||word==='reset')commands.stream.close();
 if(done||value.trim()!==word)throw Error('Window cancelled');
}

const [mode,source,destination,toolsPath,pause]=process.argv.slice(2);
ok(mode==='field', 'Start this workflow with run_workflows.py');
ok(process.versions.node.split('.')[0]==='24', 'Use Node.js 24');
const root=realpathSync(source),out=resolve(destination),kit=import.meta.dirname;
function within(base){const p=relative(base,out);return !isAbsolute(p)&&p!=='..'&&!p.startsWith('..'+sep)}
ok(!existsSync(out)&&!within(root)&&!within(kit),'fresh directory');
const lock=join(kit,'kit.lock.json');
for(const [f,h] of Object.entries(read(lock)))eq(fp(join(kit,f)),h,f);
const basis=load(root),tools=read(toolsPath);
const runtime=process.env.QZ_WORKFLOW_LINUX_STAGE;
const cache=process.env.QZ_WORKFLOW_CACHE_DIR;
const nativeEntry=base=>cache?[process.env.QZ_WORKFLOW_CACHE_ENTRY,runtime,cache]:[join(runtime||base,'launch.py')];
const native=join(out,'native/M03');
const ids={};
for(const id of ['node','python','go',runtime?'cc':'zig','openssl']){
 const [p,h]=tools[id];ok(isAbsolute(p));eq(fp(p),h,id);ids[id]=h;
}
eq(fp(process.execPath),ids.node);
mkdirSync(out);
const auth=authorization(basis.policy.permit),ops=deskOps(out,tools.python[0]);
const proofs=detached(basis,native),evidence=[];
function consume(n){
 eq(n,evidence.length+1);
 const support=binding(basis,native,n);
 processWindow(out,ops,basis,n,proofs,support,auth);
 const sources=Object.entries(ops.inventory).flatMap(([id,x])=>Object.keys(x).map(f=>'installed/'+id+'/'+f));
 put(join(out,'scope-'+n+'.json'),{additionalSource:sources,approvedNativeScope:'native/M03/round-'+n+'/scope.json',collection:false});
 evidence.push({n,at:support.window.at,anchor:support.anchor,time:new Date().toISOString()});
}
async function field(){
 const args=['-I','-B','-X','utf8',...nativeEntry(root),'start','M03','--out',join(out,'native')];
 for(const id of ['node','go',runtime?'cc':'zig','openssl'])args.push('--'+id,tools[id][0]);
 if(runtime)args.push('--jobs','1');
 const child=spawn(tools.python[0],args,{cwd:out,windowsHide:true,stdio:['pipe','pipe','inherit']});
 const done=once(child,'close').finally(()=>commands?.stream.close());const log=[];let failure;
 child.stdin.on('error',e=>{failure??=e});
 for await(const line of createInterface({input:child.stdout,crlfDelay:Infinity})){
   if(!line.startsWith('READY '))console.log(line);
   if(/^READY M03 [12]$/.test(line)){
     log.push(line);
     try{
       const n=Number(line.at(-1)),word=n===1?'next':'reset';
       consume(n);
       console.log(line);
       if(pause==='--pause')await confirmWindow(word);
       child.stdin.write(word+'\n');
     } catch(err){failure=err;child.stdin.end('reset\n')}
   }
   if(line==='VERIFIED M03')log.push(line);
 }
 const [code]=await done;
 put(join(out,'launch.json'),{code,log,ids});
 if(failure)throw failure;
 eq(log,['READY M03 1','READY M03 2','VERIFIED M03']);eq(code,0);
 for(const n of [1,2])eq(read(join(out,'window-'+n,'sources.json')),binding(basis,native,n));
}
await field();
history(out,ops,basis,proofs);
const manifest={};
function record(folder){
 for(const e of readdirSync(join(out,folder),{withFileTypes:true})){
   const name=folder?folder+'/'+e.name:e.name;
   if(name==='native')manifest['native/M03/files.json']=fp(join(native,'files.json'));
   else if(e.isDirectory())record(name);
   else manifest[name]=fp(join(out,name));
 }
}
record('');
put(join(out,'receipt.json'),{runtimeProfile:runtime?'linux-amd64':'windows-amd64',mode,native:!!native,kit:fp(lock),basis:basis.basis,evidence,manifest,product:false,scanner:false,model:false});
console.log('M03',mode,fp(join(out,'receipt.json')));
