import {input,hash,emit,read,formal} from './marks.mjs';
import {ok} from 'node:assert/strict';
import {existsSync,readFileSync,writeFileSync} from 'node:fs';
const {action,carrier,documents,receipts,card,paper}=input();
formal(carrier);
function verify(manifest){
 const {list,desk}=manifest;
 ok(read(desk,carrier).digest===hash(list),'wrong archive list');
 for(const e of list.issues)ok(read(e,'issuer').doc.carrier===carrier,'different cabinet');
 for(const r of list.receipts)ok(read(read(r,'clerk'),carrier).event[1]===carrier,'different receipt cabinet');
 return list;
}
if(action==='preserve'){
 const list=verify({list:{issues:documents,receipts},desk:card});
 const file=hash(card)+'.book';
 if(!existsSync(file))writeFileSync(file,JSON.stringify({list,desk:card}),{flag:'wx'});
 emit({address:hash(card),count:list.issues.length,proofs:list.receipts.length});
}else{
 ok(/^[a-f0-9]{64}$/.test(card));
 const kept=JSON.parse(readFileSync(card+'.book'));
 ok(hash(kept.desk)===card,'changed card');
 const list=verify(kept);
 const index=list.issues.map(e=>e.body.thing.doc.index);
 if(action==='read')emit({index,originals:list.issues.map(hash),revocation:null});
 else {
  ok(action==='reject');
  const equal=hash(index)===hash(paper);
  if(equal)writeFileSync(carrier+'.review',JSON.stringify(kept),{flag:'wx'});
  emit({acceptNew:false,restored:equal,originalHash:hash(kept),paperMatched:equal});
 }
}
