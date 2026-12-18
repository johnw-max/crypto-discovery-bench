import {run,open,requireFact,hash} from './seal.mjs';
run(({catalog,envelopes,approvals},{pins,session,node})=>{
 const release=open(catalog,node==='n732'?'n732':'n544',pins);
 requireFact(release.session===session,'wrong catalog');
 const {profiles,scope,publicKeys}=release.answer;
 const table=[],seen=new Set();
 for(const packet of envelopes){
   const id=packet.body.id;
   requireFact(publicKeys[id],'unsupported in this channel'); const source=open(packet,id,publicKeys);
   requireFact(source.session===session,'wrong reading session');
   const {batch,cycle,profile,count,channel,stamp,readings}=source.answer;
   const rule=profiles[id];
   requireFact(channel===(node==='n732'?'lab':'field') && !seen.has(batch)&&id===profile&&rule.exporter===source.node&&rule.channel===channel,'group or channel');
   seen.add(batch);
   if(rule.named){
     const permit=scope[id];
     requireFact(batch===permit.batch && stamp>=permit.start && stamp<permit.end && cycle===permit.cycle,'outside mandate');
     for(const who of permit.roles){
       const seal=approvals[id]?.[who];
       requireFact(seal && hash(open(seal,who,pins))===hash({session,permit}),'missing authorization');
     }
     if(permit.enrolled)requireFact(hash(readings?.map(x=>x.device).sort())===hash([...permit.enrolled].sort()),'meter list');
   }
   if(count!==null){
     requireFact(Number.isSafeInteger(count)&&count>=0&&readings.length===count,'count');
     const ids=new Set();
     for(const r of readings){
       requireFact(r.device.startsWith(rule.group+'-') && r.cycle===cycle &&
         Number.isSafeInteger(r.seq)&&Number.isSafeInteger(r.value)&&!ids.has(r.device),'reading identity');
       ids.add(r.device);
     }
   } else requireFact(readings===null,'unknown quantity');
   table.push({batch,profile,cycle,count,channel,original:hash(packet)});
 }
 return {table,catalog:hash(catalog)};
});
