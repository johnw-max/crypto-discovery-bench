import {appendFileSync} from 'node:fs';
export function run({journeys,cycle}){
 const queue={};
 if(journeys.issue)return {issue:journeys.issue,paymentApproved:false};
 for(const x of journeys.rows){
  if(!x.available){queue[x.id]={state:'unknown_ticket_scope'};continue}
  const rides=x.accepted.map(t=>t.observation);
  const state=x.state==='old'?'superseded_ticket':x.behind.length?'waiting_for_station_ledger':
   rides.length?'formal_ride_found':'ready_for_refund_review';
  queue[x.id]={state,behind:x.behind,rides};
  appendFileSync('review.ndjson',JSON.stringify({cycle,id:x.id,state,sources:x.accepted.map(t=>t.ridekey)})+'\n');
 }
 return {queue,paymentApproved:false};
}
