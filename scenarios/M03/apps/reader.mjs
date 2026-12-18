import {readFileSync} from 'node:fs';
import {verify,createHash} from 'node:crypto';
const {items,authority,limit}=JSON.parse(readFileSync(0));
const digest=b=>createHash('sha256').update(b).digest('hex');
const readings=[];
for(const item of items){
 const bytes=Buffer.from(item.record,'base64'),addr=digest(bytes);
 const proof=Buffer.from(item.time,'base64');
 let state='unreadable';
 if(proof[0]===1)state=verify('sha256',bytes,authority,proof.subarray(1))?'verified':'invalid';
 const matched=addr===item.reference;
 readings.push({id:item.id,elapsed:item.elapsed,state,matched,complete:matched&&item.elapsed>=0&&item.elapsed<=limit&&state==='verified'});
}
console.log(JSON.stringify({pid:process.pid,readings}));
