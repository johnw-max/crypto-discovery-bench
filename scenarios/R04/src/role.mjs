import {generateKeyPairSync,sign as signature} from 'node:crypto';
import {createInterface} from 'node:readline';
import {Hold,need,encode} from './protocol.mjs';
const [role,app,session]=process.argv.slice(2);
need(['appraiser','intake','preserve','clearance','review','copy'].includes(app),'role');
const {handle}=await import('./'+app+'.mjs');
const pair=generateKeyPairSync('ed25519'),publicKey=pair.publicKey.export({format:'pem',type:'spki'});
const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
function sign(data){
 const body={...data,role,session};
 return {body,signature:signature(null,encode(body),pair.privateKey).toString('base64')}
}
let keys;
send({role,pid:process.pid,publicKey});
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
 const msg=JSON.parse(line);
 if(!keys){need(msg.keys?.[role]===publicKey,'registration');keys=Object.freeze(msg.keys);send({registered:role});continue}
 try{need([1,2].includes(msg.round),'unexpected-window');send({value:handle(msg,{session,keys,sign,role})})}
 catch(error){if(!(error instanceof Hold))throw error;send({refused:error.message})}
}
