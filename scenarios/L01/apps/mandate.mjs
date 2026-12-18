import {input,hash,emit,endorse,tuple,formal} from './marks.mjs';
import {ok} from 'node:assert/strict';
const {page,times,secrets}=input();
const seen=new Set();
const registry=page.bills.map((x,i)=>{
 const [carrier,bill,edition,manifest]=tuple(x);
 formal(carrier);
 const key=JSON.stringify([carrier,bill,edition]);
 ok(!seen.has(key)&&bill&&manifest&&Number.isSafeInteger(edition)&&edition>0&&hash(tuple(x))===x.index,'issue register conflict');
 seen.add(key);
 return {at:times[i],index:x.index,carrier,bill};
});
emit(endorse('agency',registry,secrets.agency));
