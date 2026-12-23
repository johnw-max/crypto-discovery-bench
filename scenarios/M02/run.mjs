import {mkdirSync,existsSync,realpathSync,readdirSync} from 'node:fs';
import {join,resolve,relative,isAbsolute,sep} from 'node:path';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';

import {ok,deepStrictEqual as equal} from 'node:assert/strict';
import {read,put,fp,office,build,settle,recover} from './office.mjs';
import {load,snapshot} from './input.mjs';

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

const [mode,envPath,destination,toolsPath,manual]=process.argv.slice(2);
ok(mode==='field', 'Start this workflow with run_workflows.py');
ok(process.versions.node.split('.')[0]==='24', 'Use Node.js 24');
const kit=import.meta.dirname,roots=realpathSync(envPath),out=resolve(destination);
function inside(base){const p=relative(base,out);return !isAbsolute(p)&&p!=='..'&&!p.startsWith('..'+sep)}
ok(!existsSync(out)&&!inside(kit)&&!inside(roots),'new external output required');
const seal=join(kit,'kit.lock.json');
for(const [name,h] of Object.entries(read(seal)))equal(fp(join(kit,name)),h,name);
const basis=load(roots);
const runtime=process.env.QZ_WORKFLOW_LINUX_STAGE;
const cache=process.env.QZ_WORKFLOW_CACHE_DIR;
const nativeEntry=base=>cache?[process.env.QZ_WORKFLOW_CACHE_ENTRY,runtime,cache]:[join(runtime||base,'launch.py')];
const native=join(out,'native/M02');
mkdirSync(out);
const workers=office(out);
let packet,archive;
const stages=[];
function step(n){
 equal(n,stages.length+1);
 const intake=snapshot(basis,n,native);
 if(n===1)packet=build(workers,basis,out);
 archive=settle(workers,out,packet,intake,n);
 const approved=Object.entries(workers.installed).flatMap(([id,files])=>Object.keys(files).map(name=>'installed/'+id+'/'+name));
 put(join(out,'scope-'+n+'.json'),{stage:n,additionalSource:approved,
  base:'native/M02/round-'+n+'/scope.json',scanned:false});
 stages.push({at:new Date().toISOString(),anchor:intake.anchor});
}
async function start(){
 ok(toolsPath&&(!manual||manual==='--pause'),'use trusted TOOLS.json with optional --pause');
 const tools=read(toolsPath),args=['-I','-B','-X','utf8',...nativeEntry(roots),'start','M02','--out',join(out,'native')];
 const ids={};
 for(const id of ['python','node','go',runtime?'cc':'zig','openssl']){
   const [p,h]=tools[id];ok(isAbsolute(p));equal(fp(p),h);ids[id]=h;
   if(id!=='python')args.push('--'+id,p);
 }
 equal(fp(process.execPath),ids.node);
 if(runtime)args.push('--jobs','1');
 const child=spawn(tools.python[0],args,{cwd:out,windowsHide:true,stdio:['pipe','pipe','inherit']});
 const done=once(child,'close').finally(()=>commands?.stream.close());
 let verified=false,failure;
 const logs=[];
 child.stdin.on('error',e=>{failure??=e});
 for await(const line of createInterface({input:child.stdout,crlfDelay:Infinity})){
   if(!line.startsWith('READY '))console.log(line);
   if(/^READY M02 [12]$/.test(line)){
     logs.push({line,when:new Date().toISOString()});
     try{
       const n=Number(line.at(-1));step(n);
       const next=n===1?'next':'reset';
       console.log(line);
       if(manual)await confirmWindow(next);
       child.stdin.write(next+'\n');
     }catch(e){failure=e;child.stdin.end('reset\n')}
   }
   if(line==='VERIFIED M02'){verified=true;logs.push({line,when:new Date().toISOString()})}
 }
 const [code]=await done;
 put(join(out,'launch.json'),{code,ids,verified,logs});
 if(failure)throw failure;
 ok(code===0&&verified&&stages.length===2,'incomplete run');
 for(const n of [1,2])equal(snapshot(basis,n,native),read(join(out,'cycle-'+n,'n799.json')).input.memo);
}
await start();
let sample;
{
 const events=read(join(native,'operations/activity/events.json'));
 sample=events.filter(x=>x.kind==='recovery').map(x=>[...x.reference,x.value]);
 equal(sample,basis.input.recovery);
}
recover(workers,out,archive,sample);
const files={};
function fingerprint(dir){
 for(const file of readdirSync(join(out,dir),{withFileTypes:true})){
   const path=dir?dir+'/'+file.name:file.name;
   if(path==='native')files['native/M02/files.json']=fp(join(native,'files.json'));
   else if(file.isDirectory())fingerprint(path);
   else files[path]=fp(join(out,path));
 }
}
fingerprint('');
put(join(out,'receipt.json'),{runtimeProfile:runtime?'linux-amd64':'windows-amd64',mode,native:!!native,session:workers.session,basis:basis.basis,kit:fp(seal),stages,files,
  collection:false,model:false,product:false});
console.log('M02',mode,'receipt',fp(join(out,'receipt.json')));
