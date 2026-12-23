import {deepStrictEqual as eq,ok} from 'node:assert/strict';
import {verify,createHash,X509Certificate} from 'node:crypto';
import {join} from 'node:path';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {hash} from './apps/ink.mjs';
export const sha=x=>createHash('sha256').update(x).digest('hex');
export const fp=file=>sha(readFileSync(file));
export const get=file=>JSON.parse(readFileSync(file));
export const put=(file,data)=>writeFileSync(file,JSON.stringify(data,null,2)+'\n',{flag:'wx'});
export function load(root){
 const base=join(import.meta.dirname,'basis.json');
 for(const [f,h] of Object.entries(get(base)))eq(fp(join(root,f)),h,f);
 const unit=join(root,'institutions/M04'),site=join(root,'estate/current/environment/cases/M04');
 const flow=get(join(unit,'flow.json')),input=get(join(site,'business/inputs.json'));
 const graph=get(join(unit,'services/graph.json')).nodes,layout=get(join(site,'layout.json'));
 const policy=get(join(import.meta.dirname,'business.json'));
 for(const step of flow.steps){
   eq(input.receipts.filter(r=>r[0]<=step.at),step.input.receipts);
   eq(step.input.slot,input.slot);eq(step.context.slot,input.slot);
   eq(step.context.minimum,input.minimum);
 }
 return {flow,input,graph,layout,policy,basis:fp(base)};
}
export function windowData(b,native,n){
 const {at,input,context}=b.flow.steps[n-1];
 const slot=input.slot;
 const items=input.receipts.map(([at,domain,reader,ref,units])=>({at,domain,reader,ref,units,
   fingerprint:sha([slot,domain,reader,ref,units].join('|'))}));
 const dir=join(native,'round-'+n),files={};
 const bytes=f=>{const buf=readFileSync(join(dir,f));files[f]=sha(buf);return buf};
 const json=f=>JSON.parse(bytes(f)),signed=bytes('exchange/document.json');
 const key=bytes('exchange/sender.pem');
 ok(verify(null,signed,key,bytes('exchange/detached.sig')));
 eq(sha(key),fp(join(native,'repos/n514/signer.pem')));
 const delivery=bytes('exchange/outbox.json');eq(delivery,bytes('exchange/inbox.json'));
 eq(Buffer.from(JSON.parse(delivery).message,'base64'),signed);
 const original=JSON.parse(signed);
 eq(original,{name:'n514',stage:n,document:{slot,items}});
 const trace=json('exchange/trace.json'),received=json('exchange/result.json');
 eq([trace.at,trace.transport,trace.received.signature_verified,trace.received.delivery.sha256],[at,'file',true,sha(delivery)]);
 const action=bytes('technical/operation.json'),op=JSON.parse(action);
 ok(verify('sha256',action,bytes('technical/receipt.pem'),bytes('technical/operation.sig')));
 eq([op.stage,op.office,op.document,op.signed_mail],[n,'n262',sha(signed),sha(delivery)]);
 const scope=json('scope.json'),technical=json('technical/trace.json'),svc=json('technical/services.json');
 const index=bytes('technical/index.json');
 eq(technical.delivery,'file');
 const jobs=technical.result.invocations;eq(jobs.length,1);
 const j=jobs[0];
 eq([j.name,j.exit,j.image,j.input_sha256,j.output_sha256,j.parent],[(process.platform==='linux'?'offers.elf':'offers.exe'),0,sha(bytes((process.platform==='linux'?'software/n262/bin/offers.elf':'software/n262/bin/offers.exe'))),sha(signed),sha(index),scope.hosts.n262.pid]);
 const other=sha(bytes((process.platform==='linux'?'software/n514/releases/offers.exe':'software/n514/releases/offers.elf')));
 for(const file of ['trace.json','index.json','services.json'])eq(files['technical/'+file],op.parts[file]);
 const registry=get(join(native,'role-identities.json'));
 eq(svc.registration,fp(join(native,'role-identities.json')));
 const claims={},inputs={},values={};
 for(const [i,row] of b.graph.entries()){
   const id=row.id,path='transactions/'+id;
   const pem=bytes('nodes/svc-'+id+'/unit/signer.pem'),message=json(path+'.json');
   const payload=Buffer.from(message.payload,'base64'),raw=bytes(path+'.input.json');
   eq(registry.signers[id],sha(pem));ok(verify(null,payload,pem,Buffer.from(message.signature,'base64')));
   const record=JSON.parse(payload),job=svc.workers[i];
   eq([record.id,record.stage,record.parents,record.inputSHA256],[id,n,Object.fromEntries(row.parents.map(p=>[p,claims[p]])),sha(raw)]);
   eq([job.pid,job.hash,job.transfer],[scope.hosts['svc-'+id].pid,sha(payload),files[path+'.json']]);
   inputs[id]=JSON.parse(raw);claims[id]=sha(payload);values[id]=record.result;
   if(row.inputs.includes('context'))eq(inputs[id].context,context);
   if(row.inputs.includes('document'))eq(inputs[id].document,original.document);
 }
 const close=values['offline-close'];
 eq(close.usableUnits,received.net);eq(received.confirmed,close.confirmedOffers);
 const {selected,retained}=json('volumes.json');
 const certs={};
 for(const mount of b.layout.rounds[n-1].files){
   const {node,volume,slot}=mount;ok(selected[node].includes(volume));
   for(const item of mount.items){
     const rel=slot+'/'+item.file+'.crt',label=b.layout.identities[item.cert].subject;
     const raw=bytes('nodes/'+node+'/'+volume+'/'+rel),cert=new X509Certificate(raw);
     eq(sha(raw),retained[node][volume][rel]);
     certs[node+'/'+label]={volume,rel,sha256:sha(raw),spki:sha(cert.publicKey.export({format:'der',type:'spki'}))};
   }
 }
 const live=svc.workers[b.graph.findIndex(x=>x.id==='slot-filter')].readback;
 const next=technical.credentials.index;
 const local=new X509Certificate(bytes('nodes/n514/issuance/edition.crt'));eq(sha(local.raw),next.cert);
 const scopeProof={selected,retained514:retained.n514.area910,retained262:retained.n262.area910,
    certs,live,disk:existsSync(join(dir,'nodes/svc-slot-filter/unit/service.crt')),
    target:scope.targets.filter(x=>x.node==='svc-slot-filter')};
 return {mode:'native file',slot,at,items:original.document.items,context:inputs['award-ledger'].context,
    anchor:sha(action),files,scopeProof,jobs,other,alternateReleaseTarget:process.platform==='linux'?'windows-amd64':'linux-amd64',credentials:next,close,received,index:JSON.parse(index)};
}
