export function run({record,roster,entered}){
 const slot=JSON.stringify(record.scope);
 const occurrence=JSON.stringify([...record.scope,record.ticket]);
 const found=entered.includes(occurrence);
 const route=!record.frame?'diagnose_reader_frame':!record.trustsIssuer?'issuer_review':
  roster[slot]!==record.revision?'schedule_review':found?'duplicate_read':'seat_ledger_intake';
 return {route,slot,occurrence,revision:record.revision,alreadyKnown:found};
}
