import {readFileSync} from 'node:fs';
import {need,source,immutable,caseIndex,digest,journal} from './protocol.mjs';
export function handle({round},ctx){
 const stamp=source('custody',round);
 const {case:id,object,photo,reviewUntil,retentionYears}=stamp.result;
 const file={case:id,object,photo};
 if(round===1)immutable('storage/target.dat',readFileSync('r1/target.dat'));
 const target=readFileSync('storage/target.dat'),card=caseIndex(file);
 need(target.toString().split('\n')[0]===['SYNTHETIC-TARGET',id,object,photo].join(','),'different-image');
 const prior=immutable('storage/case-index.json',card);
 immutable('storage/target-digest',Buffer.from(digest(target)));
 return journal('custody',ctx.sign({round,file,index:digest(card),target:digest(target),prior,reviewUntil,retentionYears,custodyRecord:stamp.digest}))
}
