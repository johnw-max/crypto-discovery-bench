import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {readFileSync as read,writeFileSync as write,mkdirSync,copyFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {verify} from 'node:crypto';
import {sha,verifyOffer,checkIndex,requireValue,openTicket} from './app/link.mjs';
const root=fileURLToPath(new URL('.',import.meta.url));
export function authenticated(frame,round,issuer,pins){
 const {packet,index,operation,sig,receiptKey,invocation,program,journal,forwarded}=frame;
 requireValue(sha(issuer)===pins.origin&&sha(receiptKey)===pins.operations,'registered-offices');
 const doc=verifyOffer(packet,issuer,round,'n450');
 checkIndex(doc,JSON.parse(index));
 requireValue(verify('sha256',operation,receiptKey,sig),'operation-signature');
 const binding=JSON.parse(operation);
 requireValue(binding.stage===round && binding.document===doc.digest && binding.signed_mail===doc.wire && binding.office==='n531','operation-scope');
 for(const [name,x] of [['index.json',index],['trace.json',invocation],['journal.out',forwarded]])
   requireValue(binding.parts[name]===sha(x),'operation-part');
 const [gen,sink]=JSON.parse(invocation).result.invocations;
 requireValue(gen.name==='session.exe'&&sink.name==='journal.exe'&&gen.image===sha(program)&&sink.image===sha(journal),'installed-image');
 requireValue(gen.exit===0&&sink.exit===0&&gen.input_sha256===doc.digest&&gen.output_sha256===sha(index)&&
   sink.input_sha256===gen.output_sha256&&sink.output_sha256===sha(forwarded),'invoked-image');
 const source={batch:frame.batch,services:frame.services,operation:operation.toString('base64'),receipt:sig.toString('base64')};
 return {doc,input:{packet,index:JSON.parse(index),stage:round},source};
}
export function loadFrame(dir){
 const get=f=>read(resolve(dir,f));
 return {packet:get('exchange/inbox.json').toString('utf8'),index:get('technical/index.json'),operation:get('technical/operation.json'),
 sig:get('technical/operation.sig'),receiptKey:get('technical/receipt.pem'),invocation:get('technical/trace.json'),
 batch:get('transactions/charge-archive.json').toString('utf8'),services:get('technical/services.json').toString('utf8'),
 program:get('software/n531/bin/session.exe'),journal:get('software/n531/bin/journal.exe'),forwarded:get('technical/journal.out')};
}
export async function station(dir,config,issuer,trust){
 requireValue(sha(issuer)===trust.pins.origin && sha(trust.operations)===trust.pins.operations &&
    sha(trust.meter)===trust.pins.meter,'station-enrollment');
 const roles={},seen=new Set();
 async function start(role,script,inputs){
   const home=resolve(dir,role);mkdirSync(home);
   for(const name of [script,'link.mjs','sequence.mjs',...(role==='charges'?['accounts.mjs']:[])])copyFileSync(resolve(root,'app',name),resolve(home,name));
   write(resolve(home,'origin.pem'),issuer);
   for(const [file,raw] of Object.entries(inputs))write(resolve(home,file),raw);
   const child=spawn(process.execPath,['--disable-warning=ExperimentalWarning','--permission','--allow-fs-read='+home,'--allow-fs-write='+home,script],
     {cwd:home,env:{SystemRoot:process.env.SystemRoot},windowsHide:true,stdio:['pipe','pipe','pipe']});
   const done=once(child,'close'),err=[];
   const item=roles[role]={child,done,err,home};
   child.stderr.on('data',s=>err.push(s.toString()));
   const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
   const next=async()=>{const line=await lines.next();if(line.done)throw Error(role+' aborted: '+err.join('').slice(0,450));return JSON.parse(line.value)};
   const hello=await next();
   requireValue(hello.role===role&&hello.pid===child.pid&&!seen.has(hello.publicKey),'station-identity');
   seen.add(hello.publicKey);
   write(resolve(home,'role.pem'),hello.publicKey);
   item.hello=hello;
   item.send=async request=>{child.stdin.write(JSON.stringify(request)+'\n');return next()};
   item.check=(ticket,doc)=>openTicket(ticket,hello.publicKey,role,doc);
 }
 async function stop(){
   const results=[];
   for(const x of Object.values(roles))x.child.stdin.end();
   for(const x of Object.values(roles)){
     const [exit,signal]=await x.done;
     results.push({...x.hello,exit,signal});
   }
   return results;
 }
 try{
   await start('receiver','q-desk.mjs',{'station.json':JSON.stringify(config.station)});
   await start('holder','p-desk.mjs',{'holder.json':JSON.stringify(config.holder),'receiver.pem':roles.receiver.hello.publicKey});
   await start('charges','charges.mjs',{'ledger.json':JSON.stringify(config.ledger),'holder.pem':roles.holder.hello.publicKey,'meter.pem':trust.meter,'operations.pem':trust.operations});
   return {...roles,stop};
 }catch(e){await stop();throw e}
}
