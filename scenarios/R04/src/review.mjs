import {readFileSync,readdirSync} from 'node:fs';
import {authenticated,need,digest,journal,ref,same,binding,acceptable} from './protocol.mjs';
export function handle(msg,ctx){
 const {round,intake,custody,report,replies}=msg;
 const original=authenticated(custody,'preserve',ctx,round);
 if(msg.op==='assemble'){
  const request=JSON.parse(readFileSync('appeal.json'));
  need(same(original.file,{case:request.case,object:request.object,photo:request.photo}),'different-case');
  const files=readdirSync('dockets').map(name=>JSON.parse(readFileSync('dockets/'+name)));
  const approvals=files.map(row=>authenticated(row,'review',ctx)).sort((a,b)=>a.round-b.round);
  need(approvals.length===round&&approvals.every((row,i)=>row.round===i+1&&row.index===original.index&&row.target===original.target&&row.day<request.day),'incomplete-file');
  const attachments=approvals.filter(a=>a.admissible).map(a=>a.item.report);
  return journal('appeals',ctx.sign({round,day:request.day,id:request.appeal,room:request.room,index:original.index,target:original.target,attachments,decisions:approvals.map(a=>ref(a))}))
 }
 const claim=authenticated(intake,'intake',ctx,round);
 need(ref(report)===claim.preserved&&same(claim.attachment,report.body.opinion),'replaced-opinion');
 const verified=claim.recorded==='valid'&&claim.verified===ref(report);
 if(verified){
  const opinion=acceptable(report,ctx,claim.day);
  need(opinion.subject===ref(claim.attachment)&&opinion.subject===claim.dossier_index,'wrong-appraisal-subject')
 }
 const item=claim.attachment;
 const matches=original.file.case===item.case&&original.file.object===item.object;
 const request=binding(intake,custody),missing=[];
 for(const role of ['warehouse','ledger']){
  if(!replies[role]){missing.push(role);continue}
  const letter=authenticated(replies[role],role,ctx,round);
  need(same(letter.request,request),'unrelated-clearance');
  if(letter.response!=='confirmed')missing.push(role)
 }
 const admissible=matches&&verified;
 const state=!matches?'identity_discrepancy':(!verified||missing.length)?'review_queue':'ready_for_refund_review';
 return journal('dockets',ctx.sign({round,item,day:claim.day,request,admissible,verified,missing,state,index:original.index,target:original.target,receipts:Object.values(replies).map(ref)}))
}
