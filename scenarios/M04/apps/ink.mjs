import {createHash,generateKeyPairSync,sign,verify,constants} from 'node:crypto';
import {readFileSync} from 'node:fs';
export const hash=x=>createHash('sha256').update(Buffer.from(JSON.stringify(x))).digest('hex');
export const data=()=>JSON.parse(readFileSync(0));
export const respond=result=>console.log(JSON.stringify({pid:process.pid,openssl:process.versions.openssl,result}));
export function pair(id){
 const pair=['A7','M3'].includes(id)?generateKeyPairSync('ml-dsa-65'):['A6','B8'].includes(id)?generateKeyPairSync('rsa',{modulusLength:2048}):generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 return {public:pair.publicKey.export({format:'pem',type:'spki'}),secret:pair.privateKey.export({format:'pem',type:'pkcs8'})};
}
function profile(id,key){
 if(['A6','B8'].includes(id))return ['sha256',{key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}];
 return [['A7','M3'].includes(id)?null:'sha256',key];
}
export function issue(id,secret,record){
 const body={id,record},[algo,key]=profile(id,secret);
 return {body,signature:sign(algo,Buffer.from(JSON.stringify(body)),key).toString('base64')};
}
export function read(packet,id,pins){
 if(!packet||packet.body.id!==id||!pins[id])throw Error('unrecognized identity');
 const [algo,key]=profile(id,pins[id]);
 if(!verify(algo,Buffer.from(JSON.stringify(packet.body)),key,Buffer.from(packet.signature,'base64')))throw Error('unverified record');
 return packet.body.record;
}
