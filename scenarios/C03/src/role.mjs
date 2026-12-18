import {generateKeyPairSync,sign as signBytes} from 'node:crypto';
import {createInterface} from 'node:readline';
import {need,Refusal,encode} from './record.mjs';
const [role,session]=process.argv.slice(2);
need(['catalog','cache','application','desk'].includes(role),'unknown-role');
const {respond}=await import('./'+role+'.mjs');
const pair=generateKeyPairSync('ed25519');
const publicKey=pair.publicKey.export({format:'pem',type:'spki'});
const sign=x=>{
 const body={type:'local-record',session,role,...x};
 return {body,signature:signBytes(null,encode(body),pair.privateKey).toString('base64')}
};
const send=o=>process.stdout.write(JSON.stringify(o)+'\n');
send({role,pid:process.pid,publicKey});
let keys;
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
 const msg=JSON.parse(line);
 if(!keys){need(msg.keys?.[role]===publicKey,'registration');keys=Object.freeze(msg.keys);send({registered:role});continue}
 try{need([1,2].includes(msg.round),'round');send({value:respond(msg,{session,keys,sign})})}
 catch(error){if(!(error instanceof Refusal))throw error;send({refused:error.message})}
}
