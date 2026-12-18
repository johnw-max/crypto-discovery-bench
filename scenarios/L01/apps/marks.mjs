import {createHash,sign,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {ok} from 'node:assert/strict';
export const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export const input=()=>JSON.parse(readFileSync(0));
export const emit=value=>console.log(JSON.stringify({pid:process.pid,crypto:process.versions.openssl,value}));
export function endorse(who,thing,key){
 const body={who,thing};
 return {body,signature:sign('sha256',Buffer.from(JSON.stringify(body)),key).toString('base64')};
}
export function read(s,who){
 ok(/^[a-z]+$/.test(who)&&s?.body.who===who,'wrong authority');
 const key=readFileSync(who+'.pem');
 ok(verify('sha256',Buffer.from(JSON.stringify(s.body)),key,Buffer.from(s.signature,'base64')),'invalid signature');
 return s.body.thing;
}
export const tuple=doc=>[doc.carrier,doc.bill,doc.edition,doc.manifest];
export const formal=c=>{ok(c==='river'||c==='sea','unknown carrier');return c};
