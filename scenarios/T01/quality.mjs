import assert from 'node:assert/strict';
function stamp(value){
 const m=/^(\d+) ([01]\d|2[0-3]):([0-5]\d)$/.exec(value);assert.ok(m);
 return Number(m[1])*1440+Number(m[2])*60+Number(m[3]);
}
export function run({registry,tests}){
 const rows=registry.entries.map(row=>{
  const valid=tests.filter(([at,id,event,revision])=>id===row.session&&event==='household_probe'&&(!revision||revision===row.revision));
  const after=valid.filter(([at,,,revision])=>row.first&&revision===row.revision&&stamp(at)>stamp(row.first));
  return {...row,observed:valid.length,postChecks:after.length,action:row.status!=='received'?'check-receipt':!after.length?'book-new-sample':'documented'};
 });
 return {rows,confirmed:rows.filter(r=>r.status==='received'&&r.observed>0).map(r=>r.region)};
}
