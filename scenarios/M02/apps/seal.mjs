import {createHash,sign,verify,constants} from 'node:crypto';
import {readFileSync} from 'node:fs';
export const bytes=x=>Buffer.from(JSON.stringify(x));
export const digest=x=>createHash('sha256').update(x).digest('hex');
export const hash=x=>digest(bytes(x));
export function requireFact(ok,message){if(!ok)throw Error(message)}
function options(profile,key){
 if(profile==='A1')return ['sha256',{key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}];
 if(profile==='A2'||profile==='B2')return [null,key];
 return ['sha256',key];
}
export function seal(id,key,content){
 const body={id,content};
 const [alg,p]=options(id,key);
 return {body,signature:sign(alg,bytes(body),p).toString('base64')};
}
export function open(wrapped,id,pins){
 requireFact(pins[id],'key unavailable '+id);
 requireFact(wrapped.body.id===id,'signer mismatch '+id);
 const [alg,p]=options(id,pins[id]);
 requireFact(verify(alg,bytes(wrapped.body),p,Buffer.from(wrapped.signature,'base64')),'seal mismatch '+id);
 return wrapped.body.content;
}
export function run(fn){
 const {node,identity,key,pins,input,session}=JSON.parse(readFileSync(0));
 const answer=fn(input,{node,pins,session});
 const signed=seal(identity,key,{node,session,inputHash:hash(input),answer});
 process.stdout.write(JSON.stringify({pid:process.pid,node:process.version,openssl:process.versions.openssl,signed}));
}
