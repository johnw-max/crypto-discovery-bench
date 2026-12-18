import {route,source,need,ref} from './protocol.mjs';
export function handle(msg,ctx){
 const {submitted:e,path}=route(msg,ctx),round=msg.round;
 const book=source('dispatch-book',round);
 const eligible=book.result.rows.filter(([zone,queue,connection,batch])=>zone===e.region&&queue===path.queue&&connection===e.connection&&batch===e.batch);
 need(eligible.length<=1,'duplicate-dispatch');
 need(path.formatOK||eligible.length===0,'returned-with-dispatch');
 const row=eligible[0];
 const mode=!path.formatOK?'return':row?'send':'pending';
 return ctx.sign({round,id:e.id,route:ref(msg.route),ledger:book.digest,mode,serial:row?.[4]??null,egress:row?.[5]??null})
}
