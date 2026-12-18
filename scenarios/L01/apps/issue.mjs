import {input,hash,emit,endorse,read,tuple} from './marks.mjs';
import {ok} from 'node:assert/strict';
import {writeFileSync,readFileSync,existsSync} from 'node:fs';
const {mandate,page,secrets}=input();
const lines=read(mandate,'agency');
ok(lines.length===page.bills.length);
emit(page.bills.map((doc,i)=>{
 const m=lines[i];ok(doc.index===m.index&&hash(tuple(doc))===m.index&&doc.carrier===m.carrier&&doc.bill===m.bill,'different mandate');
 const path=m.index+'.issue',entry={issued:m.at,doc};
 if(!existsSync(path))writeFileSync(path,JSON.stringify(endorse('issuer',entry,secrets.issuer)),{flag:'wx'});
 const signed=JSON.parse(readFileSync(path));
 ok(hash(read(signed,'issuer'))===hash(entry),'changed issue');return signed;
}));
