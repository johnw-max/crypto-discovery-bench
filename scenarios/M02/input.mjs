import {readFileSync,existsSync} from 'node:fs';
import {verify,X509Certificate} from 'node:crypto';
import {join} from 'node:path';
import {deepStrictEqual as equal,ok} from 'node:assert/strict';
import {read,fp} from './office.mjs';
import {digest,hash} from './apps/seal.mjs';
export function load(root){
 const file=join(import.meta.dirname,'basis.json');
 for(const [name,d] of Object.entries(read(file)))equal(fp(join(root,name)),d,name);
 const src=join(root,'institutions/M02'),site=join(root,'estate/current/environment/cases/M02');
 const graph=read(join(src,'services/graph.json')).nodes,flow=read(join(src,'flow.json'));
 const input=read(join(site,'business/inputs.json')),layout=read(join(site,'layout.json'));
 equal(input.entries.filter(x=>x[4]==='field'),flow.steps[0].input.entries);
 equal(flow.steps[1].input,flow.steps[0].input);
 return {flow,graph,input,layout,basis:fp(file)};
}
const decode=s=>Buffer.from(s,'base64');
export function snapshot(basis,n,native){
 const step=basis.flow.steps[n-1];
 const {cycle,ledger:status}=step.context;
 const rows=step.input.entries.map(([batch,cycle,profile,count,channel])=>(
  {batch,cycle,profile,count,channel,sourceIndex:hash([channel,cycle,batch,profile,count])}));
 const base=join(native,'round-'+n),hashes={};
 const bytes=p=>{const b=readFileSync(join(base,p));hashes[p]=digest(b);return b};
 const get=p=>JSON.parse(bytes(p));
 const raw=bytes('exchange/document.json'),sender=bytes('exchange/sender.pem'),original=JSON.parse(raw);
 equal(digest(sender),fp(join(native,'repos/n567/signer.pem')));
 ok(verify(null,raw,sender,bytes('exchange/detached.sig')));
 equal(original,{stage:n,name:'n567',document:{intake:rows}});
 const mailbox=bytes('exchange/outbox.json'),mailHash=digest(mailbox);
 equal(mailbox,bytes('exchange/inbox.json'));equal(raw,decode(JSON.parse(mailbox).message));
 const transfer=get('exchange/trace.json'),answer=get('exchange/result.json'),tech=get('technical/trace.json');
 const evidence=bytes('technical/operation.json'),op=JSON.parse(evidence);
 ok(verify('sha256',evidence,bytes('technical/receipt.pem'),bytes('technical/operation.sig')));
 equal([op.office,op.stage,op.document,op.signed_mail],['n799',n,digest(raw),mailHash]);
 equal([transfer.at,transfer.sender,transfer.receiver,transfer.stage,transfer.transport,transfer.received.signature_verified],[step.at,'n567','n799',n,'tls',true]);
 const scope=get('scope.json'),route=n===1?'dispatch':'handoff';
 equal(tech.delivery,route);equal(scope.phase,n);
 const delivery=transfer.received.delivery;
 equal([delivery.status,delivery.sha256,delivery.der],[200,mailHash,tech.credentials[route].cert]);
 const {dispatch,handoff}=tech.credentials;
 const dispatchLeaf=new X509Certificate(bytes('nodes/n567/dispatch-store/service.crt'));
 equal(digest(dispatchLeaf.raw),dispatch.cert);
 equal(digest(dispatchLeaf.publicKey.export({format:'der',type:'spki'})),dispatch.spki);
 let reload=null;
 if(n===2){
   reload=get('exchange/reload.json');
   equal([reload.before.observed.status,reload.after.observed.status],[404,200]);
   equal(reload.before.disk,reload.after.disk);equal(reload.input,mailHash);
   equal(reload.before.loaded.pid,reload.after.loaded.pid);
   const forwarded=tech.result.forwarding.filter(x=>x.step===2&&x.status===200);
   equal(forwarded.length,2);
   for(const x of forwarded)equal([x.der,x.sha256],[dispatch.cert,mailHash]);
 }
 const jobs=tech.result.invocations,index=bytes('technical/index.json');
 equal(jobs.length,1);const j=jobs[0];
 equal([j.name,j.parent,j.exit,j.input_sha256,j.output_sha256,j.image],[(process.platform==='linux'?'meter.elf':'meter.exe'),scope.hosts.n799.pid,0,digest(raw),digest(index),digest(bytes((process.platform==='linux'?'software/n799/bin/meter.elf':'software/n799/bin/meter.exe')))]);
 const elf=existsSync(join(base,(process.platform==='linux'?'software/n567/releases/meter.exe':'software/n567/releases/meter.elf')))?digest(bytes((process.platform==='linux'?'software/n567/releases/meter.exe':'software/n567/releases/meter.elf'))):null;
 const registry=read(join(native,'role-identities.json')),services=get('technical/services.json');
 equal(services.registration,fp(join(native,'role-identities.json')));
 for(const name of ['trace.json','services.json','index.json'])equal(op.parts[name],hashes['technical/'+name]);
 const values={},seen={};
 for(const [i,s] of basis.graph.entries()){
   const id=s.id,root='transactions/'+id,packet=get(root+'.json'),worker=services.workers[i];
   const content=decode(packet.payload),key=bytes('nodes/svc-'+id+'/unit/signer.pem');
   equal(digest(key),registry.signers[id]);ok(verify(null,content,key,decode(packet.signature)));
   const m=JSON.parse(content),input=bytes(root+'.input.json');
   equal([m.stage,m.id,m.inputSHA256,m.parents],[n,id,digest(input),Object.fromEntries(s.parents.map(p=>[p,seen[p]]))]);
   equal([worker.hash,worker.transfer,worker.pid],[digest(content),hashes[root+'.json'],scope.hosts['svc-'+id].pid]);
   if(s.inputs.includes('context'))equal(JSON.parse(input).context,step.context);
   if(s.inputs.includes('document'))equal(JSON.parse(input).document,original.document);
   values[id]=m.result;seen[id]=digest(content);
 }
 equal(values['sensor-intake'].valid,rows);equal(values['posting-ledger'].status,status);
 equal(values['cycle-control'].cycle,cycle);
 const files={};
 for(const mount of basis.layout.rounds[n-1].files){
   for(const item of mount.items){
     const name='nodes/'+mount.node+'/'+mount.volume+'/'+mount.slot+'/'+item.file+'.crt';
     const leaf=new X509Certificate(bytes(name));
     files[mount.node+'/'+item.cert]=digest(leaf.raw);
   }
 }
 const gateway=services.workers[basis.graph.findIndex(s=>s.id==='intake-queues')].readback;
 const targets=scope.targets.filter(t=>['n567','n729','n799','svc-intake-queues'].includes(t.node));
 return {cycle:values['cycle-control'].cycle,status:values['posting-ledger'].status,rows:values['sensor-intake'].valid,
   routes:answer.batches,postedTotal:values['settlement-out'].postedTotal,anchor:digest(evidence),at:transfer.at,mode:'native',
   hashes,...(process.platform==='linux'?{windowsRelease:elf}:{elf}),jobs,files,dispatch,handoff,reload,targets,gateway,summary:values['settlement-out'],index:JSON.parse(index),
   gatewayFile:existsSync(join(base,'nodes/svc-intake-queues/unit/service.crt'))};
}
