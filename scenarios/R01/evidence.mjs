import {deepStrictEqual as eq,ok} from 'node:assert/strict';
import {join} from 'node:path';
import {verify,createHash,X509Certificate} from 'node:crypto';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {hash} from './apps/ink.mjs';
export const sha=x=>createHash('sha256').update(x).digest('hex');
export const fp=p=>sha(readFileSync(p));
export const get=p=>JSON.parse(readFileSync(p));
export const put=(p,value)=>writeFileSync(p,JSON.stringify(value,null,2)+'\n',{flag:'wx'});
const csv=s=>s.toString().trim().split(/\r?\n/).map(x=>x.split(','));
export function load(env){
 const lock=join(import.meta.dirname,'basis.json');
 for(const [path,h] of Object.entries(get(lock)))eq(fp(join(env,path)),h,path);
 const source=join(env,'estate/current/environment/cases/R01'),unit=join(env,'institutions/R01');
 const desk=get(join(source,'business/desk.json')),ledger=csv(readFileSync(join(source,'business/postings.csv'))).slice(1);
 const flow=get(join(unit,'flow.json')),graph=get(join(unit,'services/graph.json')).nodes;
 const layout=get(join(source,'layout.json'));
 for(const row of flow.steps){
   const batch=row.input.batch,action=desk.find(x=>x.batch===batch&&x.book==='live');
   eq(row.input.lines,ledger.filter(x=>x[0]===batch).map(([,who,value])=>[who,+value]));
   for(const key of ['book','format','reviewers','declared'])eq(row.context.desk[key],action[key]);
   eq(row.context.desk.instruction,desk.find(x=>x.batch===batch&&x.instruction)?.instruction);
 }
 return {desk,ledger,flow,graph,layout,basis:fp(lock)};
}
export function evidence(b,native,n){
 const {input,context,at}=b.flow.steps[n-1];
 const page={batch:input.batch,postings:input.lines.map(([merchant,amount])=>({merchant,amount}))};
 const fingerprint=hash(page);
 const root=join(native,'round-'+n),files={};
 const raw=f=>{const buf=readFileSync(join(root,f));files[f]=sha(buf);return buf};
 const read=f=>JSON.parse(raw(f));
 const sender=raw('exchange/sender.pem'),document=raw('exchange/document.json'),mail=raw('exchange/outbox.json');
 ok(verify(null,document,sender,raw('exchange/detached.sig')));
 eq(sha(sender),fp(join(native,'repos/n951/signer.pem')));eq(mail,raw('exchange/inbox.json'));
 eq(Buffer.from(JSON.parse(mail).message,'base64'),document);
 const original=JSON.parse(document);eq(original,{name:'n951',stage:n,document:{...page,fingerprint}});
 const trace=read('exchange/trace.json'),receiver=read('exchange/result.json'),scope=read('scope.json');
 const tech=read('technical/trace.json'),services=read('technical/services.json'),indexBytes=raw('technical/index.json');
 const opBytes=raw('technical/operation.json'),op=JSON.parse(opBytes);
 ok(verify('sha256',opBytes,raw('technical/receipt.pem'),raw('technical/operation.sig')));
 eq([op.office,op.stage,op.document,op.signed_mail],['n260',n,sha(document),sha(mail)]);
 for(const p of ['index.json','services.json','trace.json'])eq(op.parts[p],files['technical/'+p]);
 const delivery=trace.received.delivery,creds=tech.credentials;
 eq([trace.at,trace.stage,trace.transport,trace.received.signature_verified,tech.delivery],[at,n,'tls',true,'handoff']);
 eq([delivery.status,delivery.sha256,delivery.der],[200,sha(mail),creds.handoff.cert]);
 const calls=tech.result.forwarding.filter(x=>x.step===n && x.status===200);
 eq(calls.length,1);eq([calls[0].der,calls[0].sha256],[creds.dispatch.cert,sha(mail)]);
 const job=tech.result.invocations[0];
 eq([job.name,job.parent,job.exit,job.image,job.input_sha256,job.output_sha256],
    [(process.platform==='linux'?'shares.elf':'shares.exe'),scope.hosts.n260.pid,0,sha(raw((process.platform==='linux'?'software/n260/bin/shares.elf':'software/n260/bin/shares.exe'))),sha(document),sha(indexBytes)]);
 const linux=sha(raw((process.platform==='linux'?'software/n951/releases/shares.exe':'software/n951/releases/shares.elf')));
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
 eq(inputs['share-book'].document,original.document);eq(inputs['approval-desk'].context,context);
 const bank=results['bank-transfer'];eq(bank.positiveTotal,receiver.positive_total);eq(bank.queue,receiver.queue);
 eq(inputs['binary-ledger'].index,JSON.parse(indexBytes));ok(results['binary-ledger'].consistent);
 const roles={};
 for(const layer of b.layout.rounds[n-1].files){
   for(const item of layer.items){
     const base='nodes/'+layer.node+'/'+layer.volume+'/'+layer.slot+'/';
     if(item.cert){
       const cert=new X509Certificate(raw(base+item.file+'.crt'));
       roles[layer.node]={leaf:sha(cert.raw),spki:sha(cert.publicKey.export({type:'spki',format:'der'}))};
     }else if(item.proxy)roles[layer.node]={configuration:raw(base+'nginx.conf').toString()};
   }
 }
 const selected=read('volumes.json').selected;
 const targets=scope.targets.filter(x=>['n251','n353','n725','svc-merchant-net'].includes(x.node));
 const live=services.workers[b.graph.findIndex(x=>x.id==='merchant-net')].readback;
 const cmdb=readFileSync(join(native,'inventory/cmdb-export.csv'),'utf8');
 const registration=cmdb.split(/\r?\n/).find(x=>x.startsWith('Settlement Batch Approval System,'));
 const correction=readFileSync(join(native,'inventory/amendment.csv'),'utf8').split(/\r?\n/).find(x=>x.startsWith('Settlement Batch Approval System,'));
 ok(registration && correction, 'Missing registration record');
 const {fingerprint:sourceHash,...actual}=original.document;
 return {mode:'native',page:actual,at:trace.at,desk:inputs['approval-desk'].context.desk,fingerprint:sourceHash,
   anchor:sha(opBytes),bank,receiver,job,...(process.platform==='linux'?{windowsRelease:linux}:{linux}),index:JSON.parse(indexBytes),creds,roles,targets,live,selected,registration,correction,
   disk:existsSync(join(root,'nodes/svc-merchant-net/unit/service.crt')),files};
}
export function follow(b,native,kind){
 const row=b.desk.find(x=>kind==='ack'?x.channel==='transport':x.book==='lab');
 const path=join(native,'operations/activity'),startup=get(join(native,'operations/startup.json'));
 const name='events.json';eq(fp(join(path,name)),startup.activity[name]);
 const e=get(join(path,name)).find(x=>x.batch===row.batch&&x.time===row.time);
 for(const f of Object.keys(row))eq(e[f],row[f]);
 if(kind==='lab')return {mode:'base activity',row:e};
 const original=readFileSync(join(path,'dispatch-1.csv'));eq(sha(original),startup.activity['dispatch-1.csv']);
 const [first,...items]=csv(original);eq(first,['merchant','send','carry']);
 return {mode:'base activity',row:e,sha:sha(original),manifest:items.map(([name,p,c])=>[name,+p,+c])};
}
