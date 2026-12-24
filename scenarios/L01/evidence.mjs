import {deepStrictEqual as eq,ok} from 'node:assert/strict';
import {join} from 'node:path';
import {verify,createHash,X509Certificate} from 'node:crypto';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {hash} from './apps/marks.mjs';
export const sha=x=>createHash('sha256').update(x).digest('hex');
export const fp=p=>sha(readFileSync(p));
export const get=p=>JSON.parse(readFileSync(p));
export const put=(p,value)=>writeFileSync(p,JSON.stringify(value,null,2)+'\n',{flag:'wx'});
const text=f=>readFileSync(f,'utf8');
const csv=s=>s.trim().split(/\r?\n/).map(x=>x.split(','));
export function load(env){
 const lock=join(import.meta.dirname,'basis.json');
 for(const [path,h] of Object.entries(get(lock)))eq(fp(join(env,path)),h,path);
 const source=join(env,'estate/current/environment/cases/L01'),unit=join(env,'institutions/L01');
 const entries=csv(text(join(source,'business/consignment.csv'))).slice(1).map(r=>{r[3]=+r[3];return r});
 const flow=get(join(unit,'flow.json')),graph=get(join(unit,'services/graph.json')).nodes;
 const layout=get(join(source,'layout.json'));
 return {entries,flow,graph,layout,basis:fp(lock)};
}
export function evidence(b,native,n){
 const {input,context,at}=b.flow.steps[n-1];
 const until=at.slice(0,5),events=b.entries.filter(row=>n===1?row[0]<until:row[0]<=until);
 const issues=events.filter(row=>row[5]==='issue');
 const times=issues.map(r=>r[0]);
 eq(input.issued,issues.map(r=>r.slice(1,5)));
 eq(context.receipts,events.filter(r=>r[5]!=='issue'));
 const page={bills:input.issued.map(([carrier,bill,edition,manifest])=>({carrier,bill,edition,manifest,index:hash([carrier,bill,edition,manifest])}))};
 const root=join(native,'round-'+n),files={};
 const raw=f=>{const data=readFileSync(join(root,f));files[f]=sha(data);return data};
 const read=f=>JSON.parse(raw(f));
 const sender=raw('exchange/sender.pem'),document=raw('exchange/document.json'),mail=raw('exchange/outbox.json');
 ok(verify(null,document,sender,raw('exchange/detached.sig')));
 eq(sha(sender),fp(join(native,'repos/n572/signer.pem')));eq(mail,raw('exchange/inbox.json'));
 eq(Buffer.from(JSON.parse(mail).message,'base64'),document);
 const original=JSON.parse(document);eq(original,{name:'n572',stage:n,document:page});
 const trace=read('exchange/trace.json'),receiver=read('exchange/result.json'),scope=read('scope.json');
 const tech=read('technical/trace.json'),services=read('technical/services.json'),index=read('technical/index.json');
 const mirrors=read('technical/readback.json'),opBytes=raw('technical/operation.json'),op=JSON.parse(opBytes);
 ok(verify('sha256',opBytes,raw('technical/receipt.pem'),raw('technical/operation.sig')));
 eq([op.office,op.stage,op.document,op.signed_mail],['n355',n,sha(document),sha(mail)]);
 for(const p of ['index.json','services.json','trace.json','readback.json'])eq(op.parts[p],files['technical/'+p]);
 const delivery=trace.received.delivery,creds=tech.credentials;
 const path=n===1?'handoff':'dispatch';
 eq([trace.at,trace.stage,trace.transport,trace.received.signature_verified,tech.delivery,trace.early.status],[at,n,'tls',true,path,404]);
 eq([delivery.status,delivery.sha256,delivery.der],[200,sha(mail),creds[path].cert]);
 const calls=tech.result.forwarding.filter(x=>x.step===n&&x.status===200);
 eq(calls.length,1);eq([calls[0].der,calls[0].sha256],[creds.dispatch.cert,sha(mail)]);
 let reload=null;
 if(n===2){
   reload=read('exchange/reload.json');
   eq([reload.before.observed.status,reload.after.observed.status],[200,404]);
   eq(reload.before.disk,reload.after.disk);eq(reload.before.observed.der,reload.after.observed.der);
   eq(reload.input,sha(mail));eq(tech.result.separate_control,calls[0]);
 }
 const job=tech.result.invocations[0];
 eq([job.name,job.parent,job.exit,job.image,job.input_sha256,job.output_sha256],
    [(process.platform==='linux'?'waybill.elf':'waybill.exe'),scope.hosts.n355.pid,0,sha(raw((process.platform==='linux'?'software/n355/bin/waybill.elf':'software/n355/bin/waybill.exe'))),sha(document),files['technical/index.json']]);
 const linuxPath=(process.platform==='linux'?'software/n572/releases/waybill.exe':'software/n572/releases/waybill.elf');
 const linux=existsSync(join(root,linuxPath))?sha(raw(linuxPath)):null;
 const registry=get(join(native,'role-identities.json'));
 eq(services.registration,fp(join(native,'role-identities.json')));
 const results={},inputs={},signed={};
 for(const [i,x] of b.graph.entries()){
   const id=x.id,base='transactions/'+id;
   const packet=read(base+'.json'),data=Buffer.from(packet.payload,'base64'),pem=raw('nodes/svc-'+id+'/unit/signer.pem');
   eq(sha(pem),registry.signers[id]);ok(verify(null,data,pem,Buffer.from(packet.signature,'base64')));
   const record=JSON.parse(data),worker=services.workers[i],source=raw(base+'.input.json');
   eq([record.id,record.stage,record.inputSHA256,record.parents],[id,n,sha(source),Object.fromEntries(x.parents.map(p=>[p,signed[p]]))]);
   eq([worker.pid,worker.hash,worker.transfer],[scope.hosts['svc-'+id].pid,sha(data),files[base+'.json']]);
   results[id]=record.result;inputs[id]=JSON.parse(source);signed[id]=sha(data);
 }
 eq(inputs['issue-register'].document,original.document);eq(inputs['carrier-books'].context,context);
 eq(inputs['offset-index'].index,index);ok(results['offset-index'].consistent);
 const roles={};
 for(const layer of b.layout.rounds[n-1].files){
   const built=roles[layer.node]??={};
   for(const item of layer.items){
     const base='nodes/'+layer.node+'/'+layer.volume+'/'+layer.slot+'/';
     if(item.cert){
       const cert=new X509Certificate(raw(base+item.file+'.crt'));
       built[item.file]={leaf:sha(cert.raw),spki:sha(cert.publicKey.export({type:'spki',format:'der'}))};
     }else if(item.proxy)built.configuration=raw(base+'nginx.conf').toString();
   }
 }
 const volumes=read('volumes.json');
 const targets=scope.targets.filter(x=>['n572','n919','n355','n485','svc-offset-index'].includes(x.node));
 const live=services.workers[b.graph.findIndex(x=>x.id==='offset-index')].readback;
 const cmdb=text(join(native,'inventory/cmdb-export.csv'));
 const registration=cmdb.split(/\r?\n/).find(x=>x.startsWith('Carrier Document Intake System,'));
 const correction=text(join(native,'inventory/amendment.csv')).split(/\r?\n/).find(x=>x.startsWith('Carrier Document Intake System,'));
 ok(registration && correction, 'Missing registration record');
 const channels=mirrors.items.map((item,i)=>{
   const route=mirrors.routes[i],doc=i?'exchange/result.json':'exchange/document.json';
   eq(item.outcome.document,files[doc]);eq(item.content.value,i?receiver.shipments:page.bills);
   eq(route.reply.status,200);eq(route.reply.der,route.leaf.cert);
   return {leaf:route.leaf.cert,endpoint:route.peer,issuer:item.outcome.issuer,scope:item.outcome.scope};
 });
 return {native:true,at,until,times,page:original.document,receipts:inputs['carrier-books'].context.receipts,
    anchor:sha(opBytes),archive:results['dispatch-close'],receiver,index,creds,roles,registration,correction,path,reload,
    job,...(process.platform==='linux'?{windowsRelease:linux}:{linux}),targets,live,channels,selected:volumes.selected,disk:existsSync(join(root,'nodes/svc-offset-index/unit/service.crt')),files};
}
