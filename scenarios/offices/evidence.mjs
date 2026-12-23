import {createHash,verify} from 'node:crypto';
import {readFileSync as read} from 'node:fs';
import {join} from 'node:path';
import assert from 'node:assert/strict';
export const hash=data=>createHash('sha256').update(data).digest('hex');
export function receive(root,n,flow,graph,profile="windows-amd64"){
 assert.ok(["windows-amd64","linux-amd64-v1"].includes(profile),"Unknown execution profile");
 const inputs={};
 function take(rel){
  const raw=read(join(root,rel));inputs[rel]=hash(raw);return raw;
 }
 const data=k=>take('round-'+n+'/'+k);
 if(profile==='linux-amd64-v1'){
   const capability=JSON.parse(take('capability.json'));
   assert.equal(capability.profile_id,profile);
   assert.equal(capability.native.os,'linux');
   assert.equal(capability.native.arch,'amd64');
 }
 const identities=JSON.parse(take('role-identities.json'));
 const inbox=data('exchange/inbox.json'),envelope=JSON.parse(inbox);
 const signedBytes=Buffer.from(envelope.message,'base64');
 const publicKey=take('repos/'+flow.sender+'/signer.pem');
 assert.ok(verify(null,signedBytes,publicKey,Buffer.from(envelope.signature,'base64')));
 const signed=JSON.parse(signedBytes);
 assert.ok(envelope.stage===n&&signed.stage===n&&signed.name===flow.sender&&envelope.name===flow.sender);
 const op=data('technical/operation.json'),seal=JSON.parse(op);
 assert.ok(verify('sha256',op,data('technical/receipt.pem'),data('technical/operation.sig')));
 assert.ok(seal.office===flow.receiver&&seal.stage===n&&hash(inbox)===seal.signed_mail);
 const doc=data('exchange/document.json');assert.equal(hash(doc),seal.document);
 assert.deepEqual(JSON.parse(doc),signed);
 for(const [name,digest] of Object.entries(seal.parts)){
   assert.match(name,/^[a-z0-9.-]+$/i);
   assert.equal(hash(data('technical/'+name)),digest);
 }
 const services=JSON.parse(data('technical/services.json')), results={},BOM=[];
 assert.equal(services.registration,inputs['role-identities.json']);
 assert.deepEqual(services.workers.map(x=>x.id).sort(),graph.nodes.map(x=>x.id).sort());
 assert.equal(services.stage,n);
 for(const row of services.workers){
   const name=row.id;
   const signer=data('nodes/svc-'+name+'/unit/signer.pem');
   assert.equal(identities.signers[name],hash(signer));
   const wire=data('transactions/'+name+'.json');
   const t=JSON.parse(wire),bytes=Buffer.from(t.payload,'base64');
   assert.ok(verify(null,bytes,signer,Buffer.from(t.signature,'base64')));
   const message=JSON.parse(bytes);
   assert.ok(message.stage===n&&message.id===name&&row.stage===n&&hash(bytes)===row.hash&&hash(wire)===row.transfer);
   const planned=graph.nodes.find(x=>x.id===name);
   assert.ok(row.readParents.every(x=>planned.parents.includes(x)));
   const source=take('repos/svc-'+name+'/apps/'+name+'/'+name+'.mjs');
   const worker=take('repos/svc-'+name+'/apps/'+name+'/worker.mjs');
   results[name]=message.result;
   BOM.push({name,pid:row.pid,signer:hash(signer),digest:hash(bytes),source:hash(source),common:hash(worker),
      declared:planned.parents,inputs:row.readInputs,read:row.readParents});
 }
 const invocations=JSON.parse(data('technical/trace.json')).result.invocations;
 let prev=seal.document;
 for(const call of invocations){
   assert.match(call.name,profile==='linux-amd64-v1'?/^[\w-]+\.elf$/i:/^[\w-]+\.exe$/i);
   const prog=data('software/'+flow.receiver+'/bin/'+call.name);
   if(profile==='linux-amd64-v1')assert.ok(prog.subarray(0,4).equals(Buffer.from([0x7f,0x45,0x4c,0x46])),'Executed image must be ELF');
   assert.ok(call.image===hash(prog)&&call.exit===0&&call.input_sha256===prev);
   prev=call.output_sha256;
 }
 const m=JSON.parse(data('technical/readback.json')).module;
 for (const [name,record] of Object.entries(m.assets)){
   assert.match(name,/^bench-[\w.-]+$/);
   assert.equal(hash(data('software/'+m.host+'/handoff-binary/'+name)),record.sha256);
 }
 return {inputs,n,mail:hash(inbox),document:signed.document,readerIndex:JSON.parse(data('technical/index.json')),results,BOM,invocations,module:{host:m.host,installed:m.assets,current:m.observations.native.output}};
}
