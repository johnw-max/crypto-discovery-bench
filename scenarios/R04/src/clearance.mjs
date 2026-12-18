import {authenticated,need,source,journal,binding} from './protocol.mjs';
export function handle({round,intake,custody},ctx){
 const mailbox=source('desk-policy',round),status=mailbox.result.decisions;
 authenticated(intake,'intake',ctx,round);authenticated(custody,'preserve',ctx,round);
 need(Object.hasOwn(status,ctx.role),'not-my-ledger');
 return journal('inquiries',ctx.sign({round,request:binding(intake,custody),basis:mailbox.digest,response:status[ctx.role]}))
}
