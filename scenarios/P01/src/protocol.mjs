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
 if(round!==undefined)need(msg.body.round===round,'different-window');
 need(verify(null,encode(msg.body),ctx.keys[role],Buffer.from(msg.signature,'base64')),'wrong-signature');
 return msg.body
}
export function source(name,round){
 const base='r'+round+'/',letter=JSON.parse(readFileSync(base+'transaction.json')),payload=Buffer.from(letter.payload,'base64');
 need(verify(null,payload,readFileSync(base+'signer.pem'),Buffer.from(letter.signature,'base64')),'original-signature');
 const job=JSON.parse(payload);need(job.id===name&&job.stage===round,'source-stage');
 return {digest:digest(payload),result:job.result,input:job.inputSHA256}
}

export function minute(at){
 need(typeof at==='string'&&/^([01]\d|2[0-3]):[0-5]\d$/.test(at),'time');
 return Number(at.slice(0,2))*60+Number(at.slice(3))
}
export const identity=({district,number,edition})=>[district,number,edition];
export function filing(event,kind,ctx){
 const name=kind+'/'+ref(event)+'.json';
 immutable(name,encode(event));return ref(event);
}
