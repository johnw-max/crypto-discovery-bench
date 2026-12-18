import {verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
export function run({caseFile,envelopes}){
 const trusted=readFileSync('district.pem');
 const replies=new Map();
 const reasons=[];
 for(const {body,proof} of envelopes){
   const message=Buffer.from(body,'base64');
   if(!verify(null,message,trusted,Buffer.from(proof,'base64'))){reasons.push('signature');continue}
   const note=JSON.parse(message);
   if(JSON.stringify(note.key)!==JSON.stringify(caseFile.key)){reasons.push('scope');continue}
   if(!['on_roster','check_manually'].includes(note.result)){reasons.push('format');continue}
   const previous=replies.get(note.reference);
   if(previous&&previous!==note.result){reasons.push('conflict');continue}
   replies.set(note.reference,note.result);
 }
 const conflict=replies.size>1||reasons.includes('conflict');
 const eligibility=conflict?null:replies.size===1?[...replies.values()][0]:caseFile.applicable?'on_roster':null;
 return {...caseFile,receipts:[...replies],reasons,conflict,eligibility};
}
