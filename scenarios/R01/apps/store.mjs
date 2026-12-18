import {writeFileSync,readFileSync,existsSync} from 'node:fs';
import {incoming,check,hash,done} from './ink.mjs';
const {signed,keys,delivery,action}=incoming();
const name=delivery.document+'.json';
if(!/^[a-f0-9]{64}\.json$/.test(name))throw Error('unbound name');
if(action==='preserve'){
  if(hash(signed)!==delivery.document)throw Error('wrong document');
  if(!existsSync(name))writeFileSync(name,JSON.stringify(signed),{flag:'wx'});
}
const restored=JSON.parse(readFileSync(name));
const {contract}=check(restored,'Violet',keys);
if(hash(restored)!==delivery.document||contract.batch!==delivery.batch)throw Error('wrong stored record');
done({batch:contract.batch,address:delivery.document,action,verified:true});
