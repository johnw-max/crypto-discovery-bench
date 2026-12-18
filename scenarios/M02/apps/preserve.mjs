import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {run,open,hash,requireFact,bytes} from './seal.mjs';
run(({envelopes,register},{pins,session})=>{
 const posting=open(register,'n799',pins);
 requireFact(posting.session===session,'wrong register');
 const retained=[];
 for(const item of envelopes){
   const document=open(item,item.body.id,pins);
   requireFact(document.session===session,'retention');
   const filename=hash(item)+'.sealed';
   if(!existsSync(filename))writeFileSync(filename,bytes(item),{flag:'wx'});
   const restored=JSON.parse(readFileSync(filename));
   requireFact(hash(restored)===hash(item),'changed in archive');
   retained.push({batch:document.answer.batch??document.answer.reference,file:filename});
 }
 return {retained,register:hash(register)};
});
