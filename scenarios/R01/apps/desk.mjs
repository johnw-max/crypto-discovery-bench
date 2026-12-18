import {hash,check,stamp,incoming,done} from './ink.mjs';
const {ledger,desk,endorsements,keys,secret,anchor}=incoming();
const contract={batch:ledger.batch,net:ledger.net,positive:ledger.positive,rows:ledger.rows,fp:ledger.fp,format:desk.format,book:desk.book,anchor};
const witnesses=new Set();
const actual=ledger.rows.reduce((total,x)=>total+Math.max(0,x.credit-x.debit),0);
if(ledger.net!==ledger.rows.reduce((t,x)=>t+x.credit-x.debit,0)||actual!==ledger.positive||ledger.rows.some(x=>x.send!==Math.max(0,x.credit-x.debit)||x.carry!==Math.min(0,x.credit-x.debit))||
 new Set(ledger.rows.map(x=>x.merchant)).size!==ledger.rows.length)throw Error('bad ledger');
for(const item of endorsements){
 const id=item.body.name;
 if(!desk.reviewers.includes(id)||!['desk1','desk2'].includes(id))throw Error('reviewer not enrolled');
 const signed=check(item,id,keys);
 if(signed.docket!==hash(contract))throw Error('reviewer saw another document');
 witnesses.add(id);
}
const lane=desk.instruction==='suspend'?'suspended':
 (desk.batch!==ledger.batch||ledger.positive!==desk.declared||ledger.positive<=0)?'reconcile':
 (desk.book!=='live'||desk.format!==desk.production_format||desk.format!=='Violet')?'format_review':
 witnesses.size<2?'awaiting_second_review':'ready_for_desk_signing';
const signed=lane==='ready_for_desk_signing'?stamp('Violet',secret,{contract,endorsements}):null;
done({lane,signed,reviewers:witnesses.size});
