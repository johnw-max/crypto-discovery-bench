import {run,requireFact} from './seal.mjs';
run(({profiles,scope},{pins})=>{
 const publicKeys={};
 for(const id of Object.keys(profiles)){
   requireFact(pins[id],'missing profile');
   publicKeys[id]=pins[id];
 }
 return {profiles,scope,publicKeys};
});
