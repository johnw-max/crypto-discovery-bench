import {spawnSync} from 'node:child_process';
import {mkdirSync,copyFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {ok,deepStrictEqual as eq} from 'node:assert/strict';
import {sign} from 'node:crypto';
import {pair,issue,fp,sha,put,read,detached} from './evidence.mjs';
const apps={n586:['intake.py'],n495:['intake.py'],n779:['intake.py','check.mjs'],n858:['check.mjs'],
 n713:['check.mjs'],n412:['register.py','permission.mjs'],n744:['preserve.py','check.mjs'],n773:['reader.mjs','recall.mjs']};
export function deskOps(out,python){
 const src=join(import.meta.dirname,'apps'),inventory={};
 for(const [id,files] of Object.entries(apps)){
   const dir=join(out,'installed',id);mkdirSync(dir,{recursive:true});
   inventory[id]={};
   for(const name of files){
     copyFileSync(join(src,name),join(dir,name));
     inventory[id][name]=fp(join(dir,name));
     eq(inventory[id][name],fp(join(src,name)));
   }
 }
 const binary={node:fp(process.execPath),python:fp(python)};
 put(join(out,'installation.json'),{inventory,binary});
 function call(desk,program,data){
   const cwd=join(out,'installed',desk);
   eq(fp(join(cwd,program)),inventory[desk][program]);
   const py=program.endsWith('.py');
   const result=spawnSync(py?python:process.execPath,py?['-I','-B','-X','utf8',program]:[program],{
     cwd,windowsHide:true,input:JSON.stringify(data),encoding:'utf8',timeout:15000,
     env:{SystemRoot:process.env.SystemRoot??'',WINDIR:process.env.WINDIR??''}});
   if(result.status!==0)throw Error(desk+' '+String(result.stderr||result.error).slice(-950));
   const value=JSON.parse(result.stdout);
   eq(result.pid,value.pid);
   return value;
 }
 function batch(folder){
   const dir=join(out,folder);mkdirSync(dir);
   return (desk,program,input)=>{
     const result=call(desk,program,input);
     put(join(dir,desk+'-'+program.split('.')[0]+'.json'),{desk,program,input,result});
     return result;
   };
 }
 return {call,batch,inventory};
}
export function authorization(permit){
 const approvals={},pins={};
 for(const id of ['quality','reporting']){
   const kp=pair(id);pins[id]=kp.publicKey.export({format:'pem',type:'spki'});
   approvals[id]=issue(id,kp,Buffer.from(JSON.stringify(permit)));
 }
 return {approvals,pins};
}
export function processWindow(out,ops,b,n,proofs,source,permit){
 const folder='window-'+n,call=ops.batch(folder);
 const {at,reports,stamps,deliveries}=source.window;
 put(join(out,folder,'sources.json'),source);
 const refs={};
 for(const desk of ['n586','n495','n779']){
   const current=reports.filter(x=>(x.scope==='lab'?'n779':x.process==='continuous'?'n586':'n495')===desk);
   if(!current.length)continue;
   const intake=call(desk,'intake.py',{desk,reports:current,at});
   for(const ref of intake.items)refs[ref.ref[0]]=ref;
 }
 const packet=reports.map(row=>({row,ref:refs[row.batch],proof:proofs.report(row)}));
 const recorded=stamps.filter(x=>x.state==='registered').map(row=>({row,proof:proofs.stamp(row)}));
 const issued=packet.filter(x=>x.row.scope==='production');
 const test=packet.filter(x=>x.row.scope==='lab');
 const check=(desk,items)=>{
   const pins=Object.fromEntries(items.map(x=>[x.proof.label,proofs.pins[x.proof.label]]));
   return call(desk,'check.mjs',{desk,items,pins,seen:at}).checked;
 };
 check('n779',test);
 const signed=check('n858',issued),marks=check('n713',recorded);
 const {permit:mandate,receipts}=call('n412','permission.mjs',permit);
 const result=call('n412','register.py',{reports:signed,stamps:marks,policy:b.policy,mandate,at,deliveries,receipts,anchor:source.anchor});
 if(source.rows){
   eq(result.rows.map(x=>[x.batch,x.stampMatches,x.event?.entry??null]),
      source.rows.rows.map(x=>[x.batch,x.validCount,x.dispatch]));
 }
 call('n744','preserve.py',{issued,recorded,rows:result.rows});
 const configuration={fileBatch:b.config.permit.batch,permitBatch:b.policy.permit.batch,
  literal:b.config.permit.batch===b.policy.permit.batch,at};
 put(join(out,folder,'config-check.json'),configuration);
}
export function history(out,ops,b,proofs){
 const call=ops.batch('cold-review'),proof=proofs.old();
 call('n744','check.mjs',{desk:'n744',items:[{proof}],pins:{'K-A1':proofs.pins['K-A1']},seen:'03:20'});
 const archive=read(join(out,'window-2/n744-preserve.json')).result.saved;
 for(const object of archive)call('n773','recall.mjs',{object,labels:proofs.pins});
 const kp=pair('fixture-clock');
 const items=b.recovery.map(r=>{
    const raw=Buffer.from('synthetic backup format '+r.year_line);
    const encoded=r.proof==='readable_valid'?Buffer.concat([Buffer.from([1]),sign('sha256',raw,kp.privateKey)]):Buffer.from([3,0,8,7]);
    return {id:r.year_line,record:raw.toString('base64'),reference:sha(raw),elapsed:Number(r.elapsed_seconds),time:encoded.toString('base64')};
 });
 call('n773','reader.mjs',{items,authority:kp.publicKey.export({format:'pem',type:'spki'}),limit:b.policy.maximum_seconds});
}
