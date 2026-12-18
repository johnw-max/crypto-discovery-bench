import {spawnSync} from 'node:child_process';
import {mkdirSync,copyFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {identity,stamp,hash} from './apps/ink.mjs';
import {get,put,fp,follow} from './evidence.mjs';
const apps={n951:['rollup.py'],n260:['ink.mjs','desk.mjs'],n725:['ink.mjs','delivery.mjs'],n700:['ink.mjs','store.mjs'],
 n353:['ink.mjs','render.mjs'],n251:['ink.mjs','portal.mjs'],n355:['ink.mjs','template.mjs','parser.mjs']};
export function office(root,python){
 const keys={},privateKeys={},installed={};
 const identities={n951:[],n260:['Violet','desk1','desk2'],n725:['Violet','desk1','desk2'],n700:['Violet'],
   n353:['statement'],n251:['statement','membership'],n355:['Juniper']};
 for(const user of new Set(Object.values(identities).flat())){
    const [publicKey,secret]=identity(user==='Violet');keys[user]=publicKey;privateKeys[user]=secret;
 }
 for(const [role,files] of Object.entries(apps)){
    const dir=join(root,'apps',role);mkdirSync(dir,{recursive:true});installed[role]={};
    for(const file of files){
      const from=join(import.meta.dirname,'apps',file),to=join(dir,file);copyFileSync(from,to);eq(fp(from),fp(to));installed[role][file]=fp(to);
    }
    for(const id of identities[role]){
      const file=id+'.pem';writeFileSync(join(dir,file),keys[id]);installed[role][file]=fp(join(dir,file));
    }
 }
 put(join(root,'installation.json'),{node:fp(process.execPath),python:fp(python),installed,keys});
 function sign(id,data){return stamp(id,privateKeys[id],data)}
 function call(role,app,input){
   const dir=join(root,'apps',role);ok(apps[role].includes(app));
   for(const [f,h] of Object.entries(installed[role]))eq(fp(join(dir,f)),h);
   const payload={...input};
   const key={n260:'Violet',n355:'Juniper',n353:'statement'}[role];
   if(key&&app!=='parser.mjs'){payload.secret=privateKeys[key]}
   const pythonMode=app.endsWith('.py');
   const child=spawnSync(pythonMode?python:process.execPath,pythonMode?['-I','-B','-X','utf8',app]:[app],{cwd:dir,input:JSON.stringify(payload),encoding:'utf8',
      timeout:12000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot??'',WINDIR:process.env.WINDIR??''}});
   if(child.status!==0)throw Error(role+' '+String(child.stderr||child.error).slice(-600));
   const msg=JSON.parse(child.stdout);eq(msg.pid,child.pid);
   return {role,app,input,...msg};
 }
 function stage(name){
   const folder=join(root,name);mkdirSync(folder);
   return (role,app,inputs,label=role)=>{
     const result=call(role,app,inputs);put(join(folder,label+'.json'),result);return result.value;
   };
 }
 function select(...ids){return Object.fromEntries(ids.map(k=>[k,keys[k]]))}
 return {call,stage,sign,select,keys,installed};
}
export function prepare(office,ledger,desk,anchor){
 const docket=hash({batch:ledger.batch,net:ledger.net,positive:ledger.positive,rows:ledger.rows,fp:ledger.fp,
    format:desk.format,book:desk.book,anchor});
 const endorsements=desk.reviewers.map(name=>office.sign(name,{docket}));
 return {ledger,desk,anchor,keys:office.select('desk1','desk2'),endorsements};
}
export function closeWindow(root,o,b,frame,n){
 const dir='window-'+n,run=o.stage(dir);
 put(join(root,dir,'frame.json'),frame);
 const {page,desk,anchor,fingerprint}=frame;
 const ledger=run('n951','rollup.py',{page,fingerprint});
 const source=b.desk.find(row=>row.batch===page.batch&&row.book==='live');
 const decision=run('n260','desk.mjs',prepare(o,ledger,desk,anchor));
 if(frame.bank){
   eq(frame.bank.positiveTotal,ledger.positive);eq(frame.bank.queue,decision.lane);eq(frame.index.net_cents,ledger.net);
 }
 if(decision.signed){
   const manifest=ledger.rows.map(x=>[x.merchant,x.send,x.carry]);
   const expected={time:source.time,batch:page.batch,fp:fingerprint,anchor,total:desk.declared};
   const response=run('n725','delivery.mjs',{signed:decision.signed,manifest,expected,receipt:null,keys:o.select('Violet','desk1','desk2')});
   run('n700','store.mjs',{signed:decision.signed,delivery:response,action:'preserve',keys:o.select('Violet')});
 }
 const report=run('n353','render.mjs',{ledger,lane:decision.lane});
 for(const slip of report.slips){
   const {batch,merchant}=slip.body.payload,claim=o.sign('membership',{batch,merchant,type:'contracted'});
   run('n251','portal.mjs',{claim,slip,keys:o.select('membership','statement')},'n251-'+merchant);
 }
}
export function acknowledge(root,o,b,native){
 const first=get(join(root,'window-1/n725.json'));
 const run=o.stage('later-ack'),source=follow(b,native,'ack');
 put(join(root,'later-ack/source.json'),source);
 const receipt=source.row;
 run('n725','delivery.mjs',{...first.input,manifest:source.manifest,receipt});
}
export function exercise(root,o,b,native){
 const run=o.stage('later-format'),source=follow(b,native,'lab');
 put(join(root,'later-format/source.json'),source);
 const sample=run('n355','template.mjs',{keys:o.select('Juniper'),record:source.row});
 run('n355','parser.mjs',{keys:o.select('Juniper'),bytes:JSON.stringify(sample.envelope)},'format-parse');
 const delivery=get(join(root,'later-ack/n725.json')).value;
 run('n700','store.mjs',{delivery,action:'recall',keys:o.select('Violet')});
}
