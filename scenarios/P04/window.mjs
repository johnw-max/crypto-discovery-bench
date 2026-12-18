import {createHash,verify} from 'node:crypto';
import {readFileSync as read} from 'node:fs';
export function run({rows,bulletin,attestations}){
 const {window,tender,edition,opening,cutoff}=bulletin;
 const key=read('time.pem');
 const seen=new Set(),records=[];
 for(const r of rows){
   const [w,t,e,num,stamp]=r.fields,raw=JSON.stringify(r.fields);
   if(w!==window||t!==tender||e!==edition||r.domain!=='desk'||r.validMark!==true)continue;
   if(r.clock<opening||r.clock>=cutoff||!stamp.endsWith(' '+r.clock+' UTC'))continue;
   const digest=createHash('sha256').update(raw).digest('hex');
   if(r.textRef!==digest)continue;
   const ref=JSON.stringify([r.domain,r.receipt,r.content]);
   if(seen.has(raw+ref))continue;
   seen.add(raw+ref);
   const signed=Boolean(attestations[raw])&&verify(null,Buffer.from(raw),key,Buffer.from(attestations[raw],'base64'));
   records.push({registration:r.receipt,textRef:digest,serial:num,ref,documented:signed?r.fields:null});
 }
 return {records};
}
