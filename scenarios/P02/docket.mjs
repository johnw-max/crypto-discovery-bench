import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
export function run({envelopes,scope,asof}){
 const hits=[];
 for(const {ref,raw} of envelopes){
  assert.equal(createHash('sha256').update(JSON.stringify(raw)).digest('hex'),ref,'changed decision');
  const [time,group,id,revision,serial,action,approvers,signed,copy]=raw;
  if(time>asof||JSON.stringify([group,id,revision])!==JSON.stringify(scope))continue;
  if(!/^[0-9]+$/.test(serial)||!['true','false'].includes(copy)||!['true','false'].includes(signed))return {reason:'bad-input'};
  if(signed==='true')hits.push({serial:Number(serial),action,signers:Array.from(new Set(approvers.split(',').map(x=>x.trim()).filter(Boolean))).sort(),copy:copy==='true'});
 }
 const last=hits.slice().sort((a,b)=>b.serial-a.serial)[0];
 if(!last||hits.some(x=>x.serial===last.serial&&JSON.stringify(x)!==JSON.stringify(last)))return {reason:'no-single-order'};
 return {scope,asof,last};
}
