import {readFileSync} from 'node:fs';
import {matched,need,ref,digest,immutable,slipDetails,same} from './protocol.mjs';
export function handle(msg,ctx){
 const {submitted:e,path,link}=matched(msg,ctx);
 const office=JSON.parse(readFileSync('office.json'));
 need(same({region:e.region,terminal:e.terminal,queue:path.queue,tenant:path.tenant},office),'wrong-destination');
 const packet=readFileSync('r'+msg.round+'/'+e.id+'.bin');
 need(digest(packet)===path.material,'changed-content');
 const target=(link.mode==='send'?'vault/'+e.id+'.csv':'returns/'+e.id+'.json');
 if(link.mode==='return'){
  const note=JSON.parse(packet);
  need(note.id===e.id&&note.connection===e.connection&&note.batch===e.batch&&note.source===e.content,'wrong-notice')
 }else need(digest(packet)===e.content,'wrong-deposit');
 const repeated=immutable(target,packet);
 const confirmed=digest(readFileSync(target));
 return ctx.sign({round:msg.round,outbound:ref(msg.outbound),details:slipDetails(e,path,link,confirmed),repeated})
}
