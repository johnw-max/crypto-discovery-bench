import {readFileSync} from 'node:fs';
import {authenticated,same,identity,ref,need,filing,minute} from './protocol.mjs';
export function handle({round,permit,slip,update,bulletin},ctx){
 const witness=authenticated(slip,slip?.body?.request?.desk,ctx,round);
 const {request}=witness;
 need(['portal','desk'].includes(request.desk)&&witness.op==='inspection','reader');
 const ack=authenticated(update,request.desk,ctx,round);
 const original=authenticated(permit,'issuer',ctx),list=authenticated(bulletin,'publisher',ctx,round);
 const policy=JSON.parse(readFileSync('authority.json'));
 need(ack.op==='stage'&&ack.source===ref(bulletin)&&ack.currentSeal===witness.list,'cache-evidence');
 need(witness.permit===ref(permit)&&same(identity(original.issue),identity(request)),'different-edition');
 need(request.district===policy.district&&list.district===policy.district,'different-district');
 need(original.issue.issued===null||minute(original.issue.issued)<=minute(request.at),'not-yet-effective');
 need(list.ruleRecord===witness.ruleRecord,'different-rules');
 if(witness.decision==='refer_to_desk'){
  need(ack.problems.length>0&&!witness.list&&witness.batch===null,'unsupported-hold')
 }else{
  need(ack.problems.length===0&&witness.list===ref(bulletin)&&list.batch===witness.batch&&list.batch>=policy.minimum&&Array.isArray(list.revocations),'other-batch');
  const matches=list.revocations.filter(x=>x.number===request.number&&x.version===request.edition&&minute(x.time)<=minute(request.at));
  need(witness.decision===(matches.length?'revoked':'valid_on_batch')&&same(witness.match,matches[0]??null),'inconsistent-check')
 }
 const index=ctx.sign({round,request,decision:witness.decision,receipt:ref(slip),original:ref(permit),staging:ref(update),publication:ref(bulletin)});
 filing(index,'filings');return index
}
