import {mkdirSync,existsSync,readdirSync,realpathSync} from 'node:fs';
import {resolve,relative,join,sep,isAbsolute} from 'node:path';
import {deepStrictEqual as eq,ok} from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';

import {get,put,fp,load,windowData} from './native.mjs';
import {create,slot,recovery} from './jobs.mjs';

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

const [mode,envPath,output,toolsFile,pause]=process.argv.slice(2);
ok(mode==='field', 'Start this workflow with run_workflows.py');
ok(process.versions.node.split('.')[0]==='24', 'Use Node.js 24');
const kit=import.meta.dirname,env=realpathSync(envPath),out=resolve(output),tools=get(toolsFile);
function inside(p){const r=relative(p,out);return r!=='..'&&!r.startsWith('..'+sep)&&!isAbsolute(r)}
ok(!existsSync(out)&&!inside(kit)&&!inside(env),'new external path');
const lock=join(kit,'kit.lock.json');for(const [p,h] of Object.entries(get(lock)))eq(fp(join(kit,p)),h,p);
const runtime=process.env.QZ_WORKFLOW_LINUX_STAGE;
const cache=process.env.QZ_WORKFLOW_CACHE_DIR;
const nativeEntry=base=>cache?[process.env.QZ_WORKFLOW_CACHE_ENTRY,runtime,cache]:[join(runtime||base,'launch.py')];
const b=load(env),native=join(out,'native/M04');
const toolHashes={};
for(const name of ['node','python','go',runtime?'cc':'zig','openssl']){
 const [path,sha]=tools[name];ok(isAbsolute(path));eq(fp(path),sha,name);toolHashes[name]=sha;
}
eq(fp(process.execPath),toolHashes.node);
mkdirSync(out);const ops=create(out,tools.python[0]),observations=[];
function phase(n){
 eq(n,observations.length+1);
 const frame=windowData(b,native,n);
 slot(out,ops,b,frame,n);
 const additional=Object.entries(ops.apps).filter(([node])=>n===2||node!=='n531').flatMap(([node,parts])=>Object.keys(parts).filter(f=>f!=='M3.pem'||n===2).map(f=>'apps/'+node+'/'+f));
 put(join(out,'observe-'+n+'.json'),{n,additional,scope:'native/M04/round-'+n+'/scope.json',
   coverage:'native/M04/round-'+n+'/volumes.json#selected',scanned:false});
 observations.push({n,anchor:frame.anchor,at:frame.at,completed:new Date().toISOString()});
}
async function field(){
 const args=['-I','-B','-X','utf8',...nativeEntry(env),'start','M04','--out',join(out,'native')];
 for(const tool of ['node','go',runtime?'cc':'zig','openssl'])args.push('--'+tool,tools[tool][0]);
 if(runtime)args.push('--jobs','1');
 const child=spawn(tools.python[0],args,{cwd:out,windowsHide:true,stdio:['pipe','pipe','inherit']});
 const done=once(child,'close').finally(()=>commands?.stream.close()),log=[];let failure;
 child.stdin.on('error',e=>{failure??=e});
 for await(const line of createInterface({input:child.stdout,crlfDelay:Infinity})){
   if(!line.startsWith('READY '))console.log(line);
   if(/^READY M04 [12]$/.test(line)){
     log.push(line);
     try{
       const n=Number(line.at(-1)),word=n===1?'next':'reset';phase(n);
       console.log(line);
       if(pause==='--pause')await confirmWindow(word);
       child.stdin.write(word+'\n');
     }catch(err){failure=err;child.stdin.end('reset\n')}
   }
   if(line==='VERIFIED M04')log.push(line);
 }
 const [code]=await done;
 put(join(out,'launch.json'),{code,log,toolHashes});
 if(failure)throw failure;
 eq(code,0);eq(log,['READY M04 1','READY M04 2','VERIFIED M04']);
 for(const n of [1,2])eq(get(join(out,'step-'+n,'frame.json')),windowData(b,native,n));
}
await field();
recovery(out,ops,b);
const files={};
function include(folder){
 for(const item of readdirSync(join(out,folder),{withFileTypes:true})){
   const name=folder?folder+'/'+item.name:item.name;
   if(name==='native')files['native/M04/files.json']=fp(join(native,'files.json'));
   else if(item.isDirectory())include(name);
   else files[name]=fp(join(out,name));
 }
}
include('');
put(join(out,'receipt.json'),{runtimeProfile:runtime?'linux-amd64':'windows-amd64',mode,native:!!native,kit:fp(lock),basis:b.basis,observations,files,collection:false,model:false,product:false});
console.log('M04',mode,fp(join(out,'receipt.json')));
