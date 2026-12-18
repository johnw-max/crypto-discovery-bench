// Synthetic file receipts only. No session tokens, account records or network protocol.
import {X509Certificate,createHash,verify} from 'node:crypto';
import {readFileSync,writeFileSync,existsSync,readdirSync} from 'node:fs';
export const encode=v=>Buffer.from(JSON.stringify(v));
export const digest=b=>createHash('sha256').update(b).digest('hex');
export const ref=v=>digest(encode(v));
export class Refusal extends Error{}
export function need(condition,reason){if(!condition)throw new Refusal(reason)}
export function writeOnce(path,record){
 const data=encode(record);
 if(!existsSync(path))writeFileSync(path,data,{flag:'wx'});
 const bytes=readFileSync(path);
 need(bytes.equals(data),'inconsistent-record');return digest(bytes)
}
export function publicSet(dir){
 return readdirSync(dir).filter(n=>n.endsWith('.crt')).sort().map(name=>{
  const bytes=readFileSync(dir+'/'+name),cert=new X509Certificate(bytes);
  const match=cert.subject.match(/^CN=([A-Za-z0-9-]+)$/);
  need(match&&cert.verify(cert.publicKey),'not-self-published');
  return {label:match[1],leaf:digest(cert.raw),spki:digest(cert.publicKey.export({format:'der',type:'spki'})),algorithm:cert.publicKey.asymmetricKeyType,source:digest(bytes)}
 })
}
export function gate(env,owner,ctx,round){
 need(env?.body?.type==='local-record'&&env.body.role===owner,'origin');
 need(env.body.session===ctx.session,'other-session');
 need(verify(null,encode(env.body),ctx.keys[owner],Buffer.from(env.signature,'base64')),'signature');
 need(env.body.round===round,'other-window');return env.body
}
export function compare(msg,ctx){
 const notice=gate(msg.catalog,'catalog',ctx,msg.round),installed=gate(msg.local,'cache',ctx,msg.round);
 const attached=installed.entries.filter(m=>notice.entries.some(k=>k.label===m.label&&k.spki===m.spki&&k.leaf===m.leaf));
 const gap=notice.published.filter(k=>!attached.some(entry=>entry.label===k));
 return {notice,installed,attached,gap}
}
export function business(msg,ctx){
 const {notice,installed,attached,gap}=compare(msg,ctx);
 const current=notice.rows.filter(v=>v.audience===installed.desk);
 need(current.length<=1,'ambiguous-record');
 const row=current[0];
 const material=attached.find(k=>k.label===row?.identity);
 return {notice,installed,attached,gap,row,material}
}
