// Read-only archive sample. The original owner signatures must verify without resigning.
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash,verify,createPublicKey} from 'node:crypto';
import {deepStrictEqual as eq,ok} from 'node:assert/strict';
const {object,labels}=JSON.parse(readFileSync(0));
ok(/^[a-f0-9]{64}$/.test(object));
const bytes=readFileSync(join('..','n744',object+'.record'));
const hash=b=>createHash('sha256').update(b).digest('hex');
eq(hash(bytes),object);
const record=JSON.parse(bytes);
const {original,time,row}=record;
for(const [which,item] of [['document',original],['clock',time]]){
 const msg=Buffer.from(item.proof.body,'base64');
 const key=createPublicKey(item.proof.key);
 const tag=item.proof.label;
 eq(hash(key.export({format:'der',type:'spki'})),labels[tag]);
 ok(verify(tag==='K-A2'?null:'sha256',msg,key,Buffer.from(item.proof.signature,'base64')));
 if(which==='clock'){
   eq(msg.toString(),Object.values(item.row).join('|'));
   eq(item.row.state,'registered');eq(item.row.authority,tag);
 }else{
   eq(hash(msg),row.report);eq(JSON.parse(msg),item.row);eq(item.row.signer,tag);
 }
}
for(const field of ['batch','scope','version','digest'])eq(original.row[field],time.row[field]);
ok(time.row.at>=original.row.started && time.row.at<=row.event.at);
console.log(JSON.stringify({pid:process.pid,object,original:row.report,batch:row.batch,stamp:hash(Buffer.from(time.proof.signature,'base64'))}));
