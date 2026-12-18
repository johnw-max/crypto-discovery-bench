import {run,requireFact} from './seal.mjs';
run(({row,readings,stamp})=>{
 const [batch,cycle,profile,count,channel]=row;
 requireFact(count===null?readings===null:readings.length===count,'row coverage');
 return {batch,cycle,profile,count,channel,stamp,readings};
});
