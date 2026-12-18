import {createHash,verify} from 'node:crypto';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
export const encode=x=>Buffer.from(JSON.stringify(x));
export const digest=b=>createHash('sha256').update(b).digest('hex');
export const ref=x=>digest(encode(x));
export const same=isDeepStrictEqual;
export class Hold extends Error{}
export function need(ok,reason){if(!ok)throw new Hold(reason)}
export function immutable(file,bytes){
 const existed=existsSync(file);
 if(!existed)writeFileSync(file,bytes,{flag:'wx'});
 need(readFileSync(file).equals(bytes),'conflicting-copy');
 return existed
}
export function authenticated(msg,role,ctx,round){
 need(msg?.body?.role===role,'different-role');
 need(msg.body.session===ctx.session,'different-session');
 need(msg.body.round===round,'different-window');
 need(verify(null,encode(msg.body),ctx.keys[role],Buffer.from(msg.signature,'base64')),'wrong-signature');
 return msg.body
}
export function source(name,round){
 const base='r'+round+'/',letter=JSON.parse(readFileSync(base+'transaction.json')),payload=Buffer.from(letter.payload,'base64');
 need(verify(null,payload,readFileSync(base+'signer.pem'),Buffer.from(letter.signature,'base64')),'original-signature');
 const job=JSON.parse(payload);need(job.id===name&&job.stage===round,'source-stage');
 return {digest:digest(payload),result:job.result}
}
export function record(edge,ctx,round){
 const entry=authenticated(edge,'edge',ctx,round);
 need(/^[0-9a-f]{64}$/.test(entry.id),'transfer-reference');
 return entry
}
export function route(msg,ctx){
 const submitted=record(msg.edge,ctx,msg.round),path=authenticated(msg.route,'bridge',ctx,msg.round);
 need(path.envelope===ref(msg.edge)&&path.id===submitted.id,'edge-link');
 return {submitted,path}
}
export function matched(msg,ctx){
 const {submitted,path}=route(msg,ctx);
 const link=authenticated(msg.outbound,'register',ctx,msg.round);
 need(link.route===ref(msg.route)&&link.id===submitted.id,'dispatch-link');
 need((path.formatOK&&link.mode==='send'&&Number.isInteger(link.serial))||(!path.formatOK&&link.mode==='return'&&link.serial===null),'dispatch-incompatible');
 return {submitted,path,link}
}
export function slipDetails(submitted,path,link,material){
 return {id:submitted.id,source:submitted.source,region:submitted.region,connection:submitted.connection,terminal:submitted.terminal,
  tenant:path.tenant,queue:path.queue,batch:submitted.batch,format:submitted.format,serial:link.serial,
  kind:link.mode==='send'?'deposit':'return-notice',material}
}
