import {generateKeyPairSync,sign as makeSignature} from 'node:crypto';
import {createInterface} from 'node:readline';
import {Hold,pub,need,encode} from './protocol.mjs';
const [role,session]=process.argv.slice(2);
need(['wrap','authority','reader','tenant','docket'].includes(role),'role');
const {processMessage}=await import('./roles/'+role+'.mjs');
const signing=generateKeyPairSync('ed25519');
const transport=['reader','tenant'].includes(role)?generateKeyPairSync('x25519'):null;
function sign(fields){
 const body={...fields,session,role};
 return {body,signature:makeSignature(null,encode(body),signing.privateKey).toString('base64')}
}
const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
send({role,pid:process.pid,publicKey:pub(signing),transport:transport?pub(transport):null});
let keys;
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
 const msg=JSON.parse(line);
 if(!keys){need(msg.register&&msg.register[role]===pub(signing),'registration');keys=Object.freeze(msg.register);send({registered:role});continue}
 try{send({value:processMessage(msg,{session,keys,sign,open:transport?.privateKey})})}
 catch(e){if(!(e instanceof Hold))throw e;send({refused:e.message})}
}
