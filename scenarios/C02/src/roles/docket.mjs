import {need,load,clock,native,equal,fingerprint,verify,staging,readProof} from '../protocol.mjs';
export function processMessage(msg,{session,keys,sign}){
 const stage=staging(msg.notice,keys,session);
 const change=native(msg.delivery,msg.stage,keys.publisher);
 need(equal(change,stage.change),'transfer-mismatch');
 const current=load('head.json'),target=change.staged;
 const time=clock(msg.at);
 const grant=verify(msg.authority,keys.authority,'authority',session);
 const g=grant.grant;
 const decide=(disposition,why)=>sign({purpose:'review-docket',stage:msg.stage,at:msg.at,
    disposition,why,current,changeRef:change.changeRef,staging:fingerprint(msg.notice),
    grant:fingerprint(msg.authority),read:msg.read?fingerprint(msg.read):null,
    receipt:msg.receipt?fingerprint(msg.receipt):null});
 if(!equal(current,change.previous)) return decide('hold_for_reconciliation','pointer');
 if(grant.purpose!=='tenant-delegation'||g.scope!=='production'||g.action!=='commit'||
    g.tenant!==target.tenant||g.target!==target.label||clock(g.from)>clock(change.at)||
    clock(change.at)>time||time>=clock(g.until))return decide('hold_for_reconciliation','authority');
 if(!msg.read)return decide('await_readback','no-isolation-proof');
 const read=readProof(msg.read,msg.notice,keys,session);
 need(msg.stage===read.stage&&clock(read.at)<=time,'read-window');
 if(!msg.receipt)return decide('await_tenant_receipt','no-tenant-proof');
 const receipt=verify(msg.receipt,keys.tenant,'tenant',session);
 need(receipt.purpose==='tenant-received'&&receipt.stage===msg.stage&&receipt.read===fingerprint(msg.read)&&
      equal(receipt.target,target)&&receipt.tenant===target.tenant&&receipt.content===read.content,'tenant-binding');
 need(clock(read.at)<=clock(receipt.at)&&clock(receipt.at)<=time,'receipt-window');
 return decide('ready_for_commit','both-signatures')
}
