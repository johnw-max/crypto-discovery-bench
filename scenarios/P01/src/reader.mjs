import {readFileSync,readdirSync} from 'node:fs';
import {ref,immutable,encode,source,need,identity,authenticated,minute,same,filing} from './protocol.mjs';

function evidence(raw,ctx){
 const ballot=authenticated(raw,'publisher',ctx);
 const {district,batch,revocations,snapshotDigest}=ballot;
 need(ref({district,batch,revocations})===snapshotDigest,'wrong-list-content');
 need(Number.isInteger(batch)&&batch>0,'batch');
 need(revocations===null||Array.isArray(revocations),'shape');
 return ballot
}
function latest(ctx){
 const entries=readdirSync('cache').filter(x=>/^\d+\.json$/.test(x)).sort((a,b)=>parseInt(b)-parseInt(a));
 if(!entries.length)return null;
 const raw=JSON.parse(readFileSync('cache/'+entries[0])),table=evidence(raw,ctx);
 need(table.batch===parseInt(entries[0]),'wrong-cache-position');
 return {table,raw}
}
export function handle(msg,ctx){
 const {round,request}=msg;
 const policy=JSON.parse(readFileSync('authority.json'));
 const rules=source('desk-rules',round);
 need(policy.district===rules.result.district&&policy.minimum===rules.result.min,'different-desk-rules');
 const before=latest(ctx);
 if(msg.op==='stage'){
  const b=evidence(msg.bulletin,ctx);
  need(b.district===rules.result.district,'other-district');
  need(!before||before.table.batch<=b.batch,'batch-regression');
  need(b.round===round&&b.ruleRecord===rules.digest,'not-this-publication');
  const problems=[];
  if(b.batch<rules.result.min)problems.push('old-batch');
  if(b.revocations===null)problems.push('list-not-supplied');
  if(!rules.result.listVerified)problems.push('no-attestation');
  if(problems.length)filing(msg.bulletin,'pending');
  else immutable('cache/'+b.batch+'.json',encode(msg.bulletin));
  const active=latest(ctx);
  return ctx.sign({round,op:'stage',source:ref(msg.bulletin),problems,prior:before?.table.batch??null,current:active?.table.batch??null,currentSeal:active?ref(active.raw):null})
 }
 need(msg.op==='inspect'&&ctx.role===request.desk,'wrong-counter');
 const when=minute(request.at);
 const permit=authenticated(msg.permit,'issuer',ctx);
 need(permit.day===policy.day&&permit.issuerAuthority===ref(policy)&&permit.round<=round,'outside-authority');
 need(same(identity(permit.issue),identity(request)),'wrong-copy');
 need(permit.issue.district===policy.district,'wrong-area');
 if(permit.issue.issued!==null)need(minute(permit.issue.issued)<=when,'not-issued-at-query');
 const table=before?.table;
 let decision='refer_to_desk',match=null;
 if(table&&table.district===request.district&&table.round===round&&table.ruleRecord===rules.digest&&table.revocations!==null&&table.batch>=policy.minimum){
  need(table.revocations.every(row=>minute(row.time)<=when),'not-published-yet');
  match=table.revocations.find(item=>item.number===request.number&&item.version===request.edition)??null;
  decision=match?'revoked':'valid_on_batch'
 }
 const slip=ctx.sign({round,op:'inspection',request,permit:ref(msg.permit),ruleRecord:rules.digest,list:before?ref(before.raw):null,
  batch:table?.batch??null,match,decision});
 filing(slip,'receipts');return slip
}
