import {run,open,hash,requireFact} from './seal.mjs';
run(({ archive, sample, control, input, restored, elapsed, approval },{pins,session})=>{
 const retained=open(archive,'n409',pins);
 requireFact(retained.session===session&&retained.answer.retained.some(x=>x.file===hash(sample)+'.sealed'),'unbound archive');
 requireFact(open(sample,'A1',pins).session===session,'wrong source');
 const checkpoint=open(control,'n409',pins);
 requireFact(checkpoint.session===session && checkpoint.sample===hash(sample)&&hash(checkpoint.unique)===hash(input),'reference mismatch');
 const key=([group,id,period,seq])=>JSON.stringify([group,id,period,seq]);
 const expected=new Map(input.map(x=>[key(x),x[4]]));
 const observed=new Map();let extra=0,conflicting=0;
 for(const row of restored){
   const id=key(row);
   if(observed.has(id)||!expected.has(id))extra++;
   if(expected.get(id)!==row[4])conflicting++;
   observed.set(id,row[4]);
 }
 const missing=[...expected.keys()].filter(x=>!observed.has(x)).length;
 const signatures=approval && hash(open(approval,'revenue',pins))===hash({session,input,restored,elapsed});
 const complete=elapsed>=0 && elapsed<=240 && !extra && !missing && !conflicting;
 return {elapsed,extra,missing,conflicting,complete,adjustmentReview:!!signatures&&complete,distinct:expected.size};
});
