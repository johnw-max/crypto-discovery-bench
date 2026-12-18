import {incoming,check,done} from './ink.mjs';
const {claim,keys,slip}=incoming();
const member=check(claim,'membership',keys);
const content=check(slip,'statement',keys);
if(member.type!=='contracted'||member.merchant!==content.merchant||member.batch!==content.batch)throw Error('outside statement scope');
done(content);
