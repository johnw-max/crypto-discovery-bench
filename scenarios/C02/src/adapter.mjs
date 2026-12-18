import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {verify} from 'node:crypto';
import {need,native,digest,equal,load,clock} from './protocol.mjs';
const read=(dir,file)=>readFileSync(resolve(dir,file));
const bytes=(dir,file)=>digest(read(dir,file));
// Use only the current READY folder. No historical results or future read/accept booleans.
export function ingest(dir,stage,pins){
 need([1,2].includes(stage),'stage');
 const rt=resolve(dir,'round-'+stage), tech=resolve(rt,'technical');
 const original=read(rt,'exchange/document.json');
 const detached=read(rt,'exchange/detached.sig');
 const delivery={document:original.toString('base64'),signature:detached.toString('base64')};
 const change=native(delivery,stage,pins.publisher);
 const raw=read(tech,'operation.json'),receipt=JSON.parse(raw);
 need(verify('sha256',raw,pins.receiver,read(tech,'operation.sig')),'receiver-signature');
 need(receipt.office==='n156'&&receipt.stage===stage&&receipt.document===digest(original),'office-or-document');
 const mail=read(rt,'exchange/inbox.json'),inbox=JSON.parse(mail);
 need(receipt.signed_mail===digest(mail)&&inbox.message===delivery.document&&inbox.signature===delivery.signature,'handoff-binding');
 const workers=read(tech,'services.json');
 need(receipt.parts['services.json']===digest(workers),'chain-binding');
 const idx=read(tech,'index.json'),index=JSON.parse(idx);
 need(receipt.parts['index.json']===digest(idx),'index-binding');
 need(index.changeMinute===clock(change.at)&&index.versionDelta===Number(change.staged.version)-Number(change.previous.version)&&index.changedLabel===(change.staged.label!==change.previous.label),'index');
 const service=JSON.parse(workers).workers.find(v=>v.id==='access-window');
 const env=read(rt,'transactions/access-window.json'),box=JSON.parse(env);
 const payload=Buffer.from(box.payload,'base64');
 need(service.transfer===digest(env)&&service.hash===digest(payload)&&verify(null,payload,pins.access,Buffer.from(box.signature,'base64')),'window-proof');
 const window=JSON.parse(payload);
 need(window.id==='access-window'&&window.stage===stage,'window-stage');
 const {at,grant,pointer}=window.result;
 need(equal(pointer,change.previous),'pointer-conflict');
 return {at,grant,pointer,change,delivery,stage,source:{operation:digest(raw),authorization:digest(env),publisher:digest(original),index:digest(idx)}}
}
export function pin(dir){
 return {publisher:read(dir,'repos/n626/signer.pem').toString(),
         receiver:read(dir,'round-1/technical/receipt.pem').toString(),
         access:read(dir,'round-1/nodes/svc-access-window/unit/signer.pem').toString()}
}
export function prior(dir,d){
 const key=[d.tenant,d.object,d.version];
 need(key.every(v=>/^[0-9]+$/.test(v)),'object-component');
 const raw=read(dir,'operations/objects/'+key.join('-')+'.json');
 return {raw,hash:digest(raw)}
}
