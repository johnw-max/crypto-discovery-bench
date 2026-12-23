import {mkdirSync,existsSync,readdirSync,realpathSync,statSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
 import {once} from 'node:events';
import {join,resolve,isAbsolute,relative,sep} from 'node:path';
import {load,readRound,digest,json} from './sources.mjs';
import {check,hash} from './roles/proof.mjs';
import {office,production,ancillary,put} from './operations.mjs';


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

const [mode,envPath,output,...opts]=process.argv.slice(2);
check(mode==='field', 'Start this workflow with run_workflows.py');
check(process.versions.node.split('.')[0]==='24','Node 24');
const lock=join(import.meta.dirname,'kit.lock.json');
for(const [name,h] of Object.entries(json(lock)))check(digest(join(import.meta.dirname,name))===h,'kit drift '+name);
const env=realpathSync(envPath),out=resolve(output),basis=load(env);
const inside=(p,base)=>{const loc=relative(base,p);return !isAbsolute(loc)&&loc!=='..'&&!loc.startsWith('..'+sep)};
check(!existsSync(out)&&!inside(out,env)&&!inside(out,import.meta.dirname),'fresh sibling output required');
const manual=opts.at(-1)==='--pause'; if(manual)opts.pop(); const config={};
for(let i=0;i<opts.length;i+=2){
 const key=opts[i],path=opts[i+1];
 check(['--go','--node','--zig','--cc','--python','--openssl'].includes(key)&&path&&isAbsolute(path)&&statSync(path).isFile(),'explicit tool path');
 config[key]=realpathSync(path);
}
const runtime=process.env.QZ_WORKFLOW_LINUX_STAGE;
const cache=process.env.QZ_WORKFLOW_CACHE_DIR;
const nativeEntry=base=>cache?[process.env.QZ_WORKFLOW_CACHE_ENTRY,runtime,cache]:[join(runtime||base,'launch.py')];
const native=join(out,'native','M01');
mkdirSync(out);
const ops=office(out);
let completed=0;
function consume(n){
 check(n===completed+1 && n<=2,'stage order');
 const record=readRound(basis,n,native);
 production(ops,basis,record,n,out);
 const scope={
   stage:n,source:'current native READY',
   baseScope:'native/M01/round-'+n+'/scope.json',
   additionalSource:Object.entries(json(join(out,'enrollment.json')).source).flatMap(([id,files])=>
      [...Object.keys(files),'signer.pem'].map(f=>'apps/'+id+'/'+f)),
   observedSupplementalActions:readdirSync(join(out,'work-'+n)).filter(x=>x.startsWith('n')),
   collectionPerformed:false
 };
 put(join(out,'index-'+n+'.json'),scope);
 completed=n;
}
async function field(){
 const py=config['--python'];check(py,'need fixed Python path');delete config['--python'];
 const args=['-I','-B','-X','utf8',...nativeEntry(env),'start','M01','--out',join(out,'native'),...Object.entries(config).flat(),...(runtime?['--jobs','1']:[])];
 const child=spawn(py,args,{stdio:['pipe','pipe','inherit'],windowsHide:true,cwd:out});
 const exit=once(child,'close').finally(()=>commands?.stream.close());
 const log=[];let verified=false,error;
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity});
 child.stdin.on('error',e=>{error??=e});
 for await(const line of lines){
   if(!line.startsWith('READY '))console.log(line);
   if(/^READY M01 [12]$/.test(line)){
     log.push({line,seen:new Date().toISOString()});
     try{
       consume(Number(line.at(-1)));
       log.at(-1).observed=new Date().toISOString();
       console.log(line);
       if(manual)await confirmWindow(completed===1?'next':'reset');
       child.stdin.write(completed===1?'next\n':'reset\n');
     }catch(e){error=e;child.stdin.end('reset\n')}
   }
   if(line==='VERIFIED M01'){verified=true;log.push({line,seen:new Date().toISOString()})}
 }
 const [code]=await exit;
 put(join(out,'launch.json'),{log,code,verified});
 if(error)throw error;
 check(code===0 && verified && completed===2,'native incomplete');
 for(const n of [1,2]){
   const input=json(join(out,'work-'+n,'source.json'));
   check(hash(input)===hash(readRound(basis,n,native)),'post-verify drift');
 }
}
await field();
ancillary(ops,basis,out);
const inventory={};
function append(p){
 for(const f of readdirSync(join(out,p),{withFileTypes:true})){
   const file=p?p+'/'+f.name:f.name;
   if(file==='native'){inventory['native/M01/files.json']=digest(join(native,'files.json'));continue}
   if(f.isDirectory())append(file);
   else inventory[file]=digest(join(out,file));
 }
}
append('');
put(join(out,'receipt.json'),{runtimeProfile:runtime?'linux-amd64':'windows-amd64',mode,completed,session:ops.session,nativeVerified:mode==='field',
  product:false,scan:false,source:hash(basis.lock),kit:digest(lock),inventory});
console.log(mode,'M01 completed',completed,'receipt',digest(join(out,'receipt.json')));
