import {mkdirSync,readdirSync,realpathSync,existsSync} from 'node:fs';
import {resolve,relative,join,sep,isAbsolute} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';

import {fp,get,put,load,evidence} from './evidence.mjs';
import {office,closeWindow} from './office.mjs';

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

const [mode,source,dest,toolsPath,pause]=process.argv.slice(2);
ok(mode==='field', 'Start this workflow with run_workflows.py');
ok(process.versions.node.split('.')[0]==='24', 'Use Node.js 24');
const env=realpathSync(source),kit=import.meta.dirname,out=resolve(dest),tools=get(toolsPath);
function inside(base){const a=relative(base,out);return !isAbsolute(a)&&a!=='..'&&!a.startsWith('..'+sep)}
ok(!existsSync(out)&&!inside(kit)&&!inside(env),'new external directory only');
const lock=join(kit,'kit.lock.json');for(const [file,h] of Object.entries(get(lock)))eq(fp(join(kit,file)),h,file);
const runtime=process.env.QZ_WORKFLOW_LINUX_STAGE;
const cache=process.env.QZ_WORKFLOW_CACHE_DIR;
const nativeEntry=base=>cache?[process.env.QZ_WORKFLOW_CACHE_ENTRY,runtime,cache]:[join(runtime||base,'launch.py')];
const b=load(env),native=join(out,'native/L01');
const ids={};for(const id of ['python','node','go',runtime?'cc':'zig','openssl']){
 const [p,h]=tools[id];ok(isAbsolute(p));eq(fp(p),h,id);ids[id]=h;
}
eq(ids.node,fp(process.execPath));mkdirSync(out);
const ops=office(out,tools.python[0]),windows=[];
function take(n){
 eq(n,windows.length+1);
 const frame=evidence(b,native,n);
 closeWindow(out,ops,frame,n);
 const extra=Object.entries(ops.installed).filter(([role])=>n===1?role!=='n675':role!=='n485')
   .flatMap(([role,files])=>Object.keys(files).map(f=>'apps/'+role+'/'+f));
 put(join(out,'scope-'+n+'.json'),{n,extra,base:'native/L01/round-'+n+'/scope.json',scanned:false});
 windows.push({n,at:frame.at,anchor:frame.anchor,observed:new Date().toISOString()});
}
async function start(){
 const args=['-I','-B','-X','utf8',...nativeEntry(env),'start','L01','--out',join(out,'native')];
 for(const id of ['node','go',runtime?'cc':'zig','openssl'])args.push('--'+id,tools[id][0]);
 if(runtime)args.push('--jobs','1');
 const child=spawn(tools.python[0],args,{cwd:out,windowsHide:true,stdio:['pipe','pipe','inherit']});
 const done=once(child,'close').finally(()=>commands?.stream.close()),log=[];let error;
 child.stdin.on('error',e=>{error??=e});
 for await(const line of createInterface({input:child.stdout,crlfDelay:Infinity})){
   if(!line.startsWith('READY '))console.log(line);
   if(/^READY L01 [12]$/.test(line)){
     log.push(line);
     try{
       const n=Number(line.at(-1)),word=n===1?'next':'reset';
       take(n);
       console.log(line);
       if(pause==='--pause')await confirmWindow(word);
       child.stdin.write(word+'\n');
     }catch(e){error=e;child.stdin.end('reset\n')}
   }
   if(line==='VERIFIED L01')log.push(line);
 }
 const [code]=await done;put(join(out,'launch.json'),{code,ids,log});
 if(error)throw error;
 eq(code,0);eq(log,['READY L01 1','READY L01 2','VERIFIED L01']);
 for(const n of [1,2])eq(evidence(b,native,n),get(join(out,'window-'+n,'frame.json')));
}
await start();
const files={};
function record(folder){
 for(const item of readdirSync(join(out,folder),{withFileTypes:true})){
   const path=folder?folder+'/'+item.name:item.name;
   if(path==='native')files['native/L01/files.json']=fp(join(native,'files.json'));
   else if(item.isDirectory())record(path);
   else files[path]=fp(join(out,path));
 }
}
record('');
put(join(out,'receipt.json'),{runtimeProfile:runtime?'linux-amd64':'windows-amd64',mode,kit:fp(lock),basis:b.basis,native:!!native,windows,files,scanner:false,model:false,product:false});
console.log('L01',mode,fp(join(out,'receipt.json')));
