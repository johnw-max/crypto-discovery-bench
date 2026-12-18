import {run,requireThat as need} from './basis.mjs'
import {existsSync,readFileSync,writeFileSync} from 'node:fs'
run(({balances})=>{
 const file='disputes.json'
 const cases=existsSync(file)?JSON.parse(readFileSync(file)):{}
 for(const x of balances){
   if(x.status!=='receipt-only')continue
   const k=JSON.stringify([x.network,x.contract,x.currency,x.batch])
   need(!cases[k]||cases[k].amount===x.amount,'manual-review')
   cases[k]={amount:x.amount,restriction:'suspend-resubmission'}
 }
 writeFileSync(file,JSON.stringify(cases))
 return cases
})
