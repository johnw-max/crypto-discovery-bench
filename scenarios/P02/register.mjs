export function run({decision,registrations,min}){
 if(!decision.last)return {route:'refer'};
 const {last,asof,scope}=decision;
 const codes=new Set(registrations.filter(([time,fonds,id,v])=>time<=asof&&JSON.stringify([fonds,id,v])===JSON.stringify(scope)).map(row=>row[4]));
 const route=last.action==='hold'?'hold':
  last.action!=='open'||last.signers.length<min?'refer':!last.copy?'reading_only':
  codes.size===1?'prepare_copy_certificate':'refer';
 return {scope,serial:last.serial,route,code:route==='prepare_copy_certificate'?[...codes][0]:null};
}
