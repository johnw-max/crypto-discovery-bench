import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
export function run({book,events}){
 const {volume,copy,revision,members,parts,from,time}=book;
 const matches=events.filter(([at,v,c,r,id,ok,mode])=>mode==='read'&&at>=from&&at<=time&&volume===v&&copy===c&&revision===r);
 const diagnostics=members.map(id=>{
   const sample=matches.filter(x=>x[4]===id);
   if(sample.length!==1)return {id,count:sample.length};
   const f=parts[id];assert.match(f.name,/^slice-[0-9]+\.dat$/);
   const bytes=readFileSync(f.name);
   const fingerprint=createHash('sha256').update(bytes).digest('hex');
   return {id,count:1,reported:sample[0][5],fingerprint,readback:fingerprint===f.digest,bytes:bytes.length};
 });
 return {book,diagnostics,unlisted:matches.filter(x=>!members.includes(x[4])).length,other:events.length-matches.length};
}
