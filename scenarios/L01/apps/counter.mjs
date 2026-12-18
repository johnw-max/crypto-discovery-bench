import {input,hash,emit,endorse,read,formal,tuple} from './marks.mjs';
import {ok} from 'node:assert/strict';
import {writeFileSync,readFileSync,existsSync} from 'node:fs';
const {carrier,rows,documents,trial,secrets,stop}=input();
formal(carrier);const marker=carrier+'.closed';
if(stop){
 const notice=read(stop,'clerk');
 ok(!trial&&notice.counter===formal(carrier)&&notice.action==='reject','wrong rejection scope');
 writeFileSync(marker,JSON.stringify(stop),{flag:'wx'});
 emit({acceptNew:false,carrier});
}else{
const role=trial?'practice':formal(carrier);
ok(!existsSync(marker),'cabinet suspended');
const docs=documents.map(s=>read(s,'issuer'));
emit(rows.map(event=>{
 const [at,c,bill,edition,manifest,act,lane]=event;
 ok(carrier===c&&lane===(trial?'lab':'desk')&&['receive','take'].includes(act),'wrong counter');
 if(trial)ok(c==='river'&&at>='02:15'&&at<='02:35','outside trial');
 const ref=hash([c,bill,edition,manifest]),m=docs.find(x=>x.doc.index===ref);
 ok(m&&hash(tuple(m.doc))===ref&&m.issued<=at,'unknown edition');
 const payload={event,ref};
 const file=hash(payload)+'.receipt';
 if(!existsSync(file)){
   const partner=endorse(role,payload,secrets[role]);
   const receipt=endorse('clerk',partner,secrets.clerk);
   writeFileSync(file,JSON.stringify(receipt),{flag:'wx'});
 }
 const saved=JSON.parse(readFileSync(file));
 ok(hash(read(read(saved,'clerk'),role))===hash(payload),'changed receipt');
 return saved;
}));
}
