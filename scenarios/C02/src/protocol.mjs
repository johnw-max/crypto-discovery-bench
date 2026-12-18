import * as crypto from 'node:crypto';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
export const encode = x => Buffer.from(JSON.stringify(x));
export const digest = x => crypto.createHash('sha256').update(x).digest('hex');
export const fingerprint = x => digest(encode(x));
export const equal = isDeepStrictEqual;
export const load = p => JSON.parse(readFileSync(p));
export const pub = pair => pair.publicKey.export({format:'pem',type:'spki'});
export class Hold extends Error {}
export function need(ok,why){if(!ok)throw new Hold(why)}
export function persist(p,b){
 if(existsSync(p)){need(readFileSync(p).equals(b),'immutable-conflict');return 'retained'}
 writeFileSync(p,b,{flag:'wx'});need(readFileSync(p).equals(b),'persistence');return 'stored'
}
export function clock(t){
 need(/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(t),'time');
 return Number(t.slice(0,2))*60+Number(t.slice(3))
}
export const scope = ({tenant,object,label,version}) => ({tenant,object,label,version});
export function native(doc,round,channel){
 const bytes=Buffer.from(doc.document,'base64');
 need(crypto.verify(null,bytes,channel,Buffer.from(doc.signature,'base64')),'publisher-signature');
 const packet=JSON.parse(bytes);
 need(packet.name==='n626' && packet.stage===round,'publisher-or-stage');
 const d=packet.document,from=scope(d.previous),to=scope(d.staged);
 need(equal(d.previous,from)&&equal(d.staged,to)&&from.tenant===to.tenant&&from.object===to.object,'object');
 need(fingerprint([from,to,d.at])===d.changeRef,'change-ref');clock(d.at);
 return d
}
export function verify(env,key,role,run){
 need(env?.body?.role===role,'issuer');
 need(crypto.verify(null,encode(env.body),key,Buffer.from(env.signature,'base64')),'signature');
 need(env.body.session===run,'session');
 return env.body
}
export function seal(payload,aad,destination){
 const pair=crypto.generateKeyPairSync('x25519'),nonce=crypto.randomBytes(12);
 const raw=crypto.diffieHellman({privateKey:pair.privateKey,publicKey:crypto.createPublicKey(destination)});
 const key=crypto.hkdfSync('sha256',raw,nonce,encode(aad),32);
 const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);
 cipher.setAAD(encode(aad));
 const body=Buffer.concat([cipher.update(payload),cipher.final()]);
 return {aad,ephemeral:pub(pair),nonce:nonce.toString('base64'),body:body.toString('base64'),tag:cipher.getAuthTag().toString('base64')}
}
export function unseal(box,aad,opening){
 need(equal(aad,box.aad),'wrong-object-binding');
 try{
  const iv=Buffer.from(box.nonce,'base64');
  const shared=crypto.diffieHellman({privateKey:opening,publicKey:crypto.createPublicKey(box.ephemeral)});
  const key=crypto.hkdfSync('sha256',shared,iv,encode(aad),32);
  const cipher=crypto.createDecipheriv('aes-256-gcm',key,iv);
  cipher.setAAD(encode(aad));cipher.setAuthTag(Buffer.from(box.tag,'base64'));
  return Buffer.concat([cipher.update(Buffer.from(box.body,'base64')),cipher.final()])
 }catch{throw new Hold('envelope-integrity')}
}
export function staging(s,keys,session){
 const item=verify(s,keys.wrap,'wrap',session);
 need(item.purpose==='staged-object' && item.stage===1,'stage-assertion');
 return item
}
export function readProof(r,stage,keys,session){
 const proof=verify(r,keys.reader,'reader',session);
 need(proof.purpose==='isolation-return' && proof.stage===2 && proof.staging===fingerprint(stage) &&
      proof.content===stage.body.content && equal(proof.target,stage.body.change.staged),'read-binding');
 need(clock(proof.at)>=clock(stage.body.change.at),'read-order');
 return proof
}
