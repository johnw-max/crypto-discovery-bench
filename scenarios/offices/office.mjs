import {sign,verify,createPrivateKey,createPublicKey,createHash} from 'node:crypto';
import {readFileSync as read} from 'node:fs';
import assert from 'node:assert/strict';
const {role,parent}=JSON.parse(read('post.json'));
const {run}=await import('./'+role+'.mjs');

const data=JSON.parse(read(0,'utf8'));
const privateKey=createPrivateKey(data.oneTime),publicKey=createPublicKey(privateKey);delete data.oneTime;
if(parent){
 const payload=Buffer.from(data.signed.body,'base64');
 assert.ok(verify(null,payload,read('upstream.pem'),Buffer.from(data.signed.signature,'base64')));
 const packet=JSON.parse(payload);
 assert.ok(packet.context===data.context&&packet.role===parent && packet.mail===data.mail&&packet.n===data.n);
 data.request[data.attr]=packet.result;
}
const result=run(data.request);
const body=Buffer.from(JSON.stringify({context:data.context,requestId:data.requestId,n:data.n,mail:data.mail,role,result,pid:process.pid,code:createHash('sha256').update(read(role+'.mjs')).digest('hex')}));
console.log(JSON.stringify({body:body.toString('base64'),signature:sign(null,body,privateKey).toString('base64'),key:publicKey.export({type:'spki',format:'pem'})}));
