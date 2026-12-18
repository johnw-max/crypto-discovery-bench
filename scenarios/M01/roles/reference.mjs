import {worker,check,authenticate,hash} from './proof.mjs';
worker(({archive,connected,startSec,endSec,readingUm,nominalUm},ctx,id)=>{
 check(id==='n793','standby');
 const history=authenticate(archive,'n617',ctx);
 const elapsed=endSec-startSec,delta=readingUm-nominalUm;
 return {elapsed,delta,qualified:connected && elapsed>=0 && elapsed<=360 && Math.abs(delta)<=3,archiveRead:history.opened,archiveHash:hash(archive),use:'reference'};
});
