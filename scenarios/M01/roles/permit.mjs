import {worker,check} from './proof.mjs';
worker(({policy,drawings,at},ctx,id)=>{
 check(id==='n746','issuer');
 const licenses={};
 for(const [unit,p] of Object.entries(policy)){
   const current=p.validFrom<=p.validUntil ? p.validFrom<=at&&at<p.validUntil : at>=p.validFrom||at<p.validUntil;
   licenses[unit]={...p,current,drawing:drawings[unit]};
 }
 return {at,licenses};
});
