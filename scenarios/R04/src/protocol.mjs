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


export function journal(folder,msg){
 immutable(folder+'/'+ref(msg)+'.json',encode(msg));return msg
}
export function caseIndex(file){
 return Buffer.from(JSON.stringify({case:file.case,object:file.object,photo:file.photo},null,0).replaceAll('":','": ').replaceAll('","','", "'))
}
export function attachmentLink(item){return {report:item.report,case:item.case,object:item.object}}
export function binding(intake,custody){
 return {delivery:ref(intake),sealed:ref(custody),case:custody.body.file.case,object:custody.body.file.object,report:intake.body.attachment.report}
}
export function acceptable(report,ctx,day){
 const edition=report?.body?.edition;
 const policy=JSON.parse(readFileSync('policy.json'));
 need(policy.editions.includes(edition)&&(edition===policy.editions[0]||day>=policy.dualFrom),'edition-not-authorized');
 const value=authenticated(report,'guild'+edition,ctx);
 need(value.day<=day,'future-report');
 return value
}
