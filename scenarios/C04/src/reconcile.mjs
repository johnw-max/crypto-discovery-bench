import {readFileSync} from 'node:fs';
import {route,matched,need,ref,authenticated,slipDetails,same} from './protocol.mjs';
export function handle(msg,ctx){
 const {submitted:e,path}=route(msg,ctx);
 const round=msg.round;
 const decide=(state,link=null)=>ctx.sign({round,state,id:e.id,batch:e.batch,connection:e.connection,region:e.region,
  queue:path.queue,tenant:path.tenant,ingress:e.ingress,egress:link?.egress??null,serial:link?.serial??null,
  envelope:ref(msg.edge),route:ref(msg.route),outbound:msg.outbound?ref(msg.outbound):null,slip:msg.slip?ref(msg.slip):null});
 if(!msg.outbound){need(!msg.slip,'orphan-slip');return decide('needs-dispatch-check')}
 if(msg.outbound.body?.mode==='pending'){
  const evidence=authenticated(msg.outbound,'register',ctx,round);
  need(evidence.route===ref(msg.route)&&evidence.id===e.id&&!msg.slip,'dispatch-link');
  return decide('needs-dispatch-check')
 }
 const {link}=matched(msg,ctx);
 if(!msg.slip)return decide(link.mode==='return'?'notice-unconfirmed':'deposit-unconfirmed',link);
 const desks=JSON.parse(readFileSync('directory.json'));
 const targets=Object.entries(desks).filter(([_,d])=>d.region===e.region&&d.terminal===e.terminal&&d.tenant===path.tenant&&d.queue===path.queue);
 need(targets.length===1,'not-one-destination');
 const ack=authenticated(msg.slip,targets[0][0],ctx,round);
 need(ack.outbound===ref(msg.outbound)&&same(ack.details,slipDetails(e,path,link,path.material)),'different-transfer');
 return decide(ack.details.kind,link)
}
