import {verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
const {approvals,pins,customer=[]}=JSON.parse(readFileSync(0));
const records=[];
for(const role of ['quality','reporting']){
 const paper=approvals[role];
 if(!paper||paper.label!==role)continue;
 const raw=Buffer.from(paper.body,'base64');
 if(verify('sha256',raw,pins[role],Buffer.from(paper.signature,'base64')))records.push(raw);
}
const permit=records.length===2&&records[0].equals(records[1])?JSON.parse(records[0]):null;
const receipts=[];
for(const item of customer){
 const message=Buffer.from(item.body,'base64');
 if(item.label==='recipient' && pins.recipient && verify('sha256',message,pins.recipient,Buffer.from(item.signature,'base64')))receipts.push(JSON.parse(message));
}
console.log(JSON.stringify({pid:process.pid,permit,receipts}));
