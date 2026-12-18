import {createHash,verify,sign,generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
export function incoming(){
 const payload=JSON.parse(readFileSync(0));
 for(const [name,key] of Object.entries(payload.keys??{})){
   if(!/^[a-zA-Z0-9]+$/.test(name)||readFileSync(name+'.pem','utf8')!==key)throw Error('unregistered verification key');
 }
 return payload;
}
export const done=value=>console.log(JSON.stringify({value,pid:process.pid,engine:process.versions.openssl}));
export const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function identity(rsa=false){
 const kp=rsa?generateKeyPairSync('rsa',{modulusLength:2048}):generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 return [kp.publicKey.export({format:'pem',type:'spki'}),kp.privateKey.export({format:'pem',type:'pkcs8'})];
}
export function stamp(name,secret,payload){
 const body={name,payload};
 return {body,signature:sign('sha256',Buffer.from(JSON.stringify(body)),secret).toString('base64')};
}
export function check(item,name,keys){
 if(!item||item.body.name!==name||!keys[name]||
    !verify('sha256',Buffer.from(JSON.stringify(item.body)),keys[name],Buffer.from(item.signature,'base64')))throw Error('invalid signature '+name);
 return item.body.payload;
}
