import {run,check,need,sha,load} from './basis.mjs'
run(({ticket,receipt})=>{
 const who=load('receivers.json')[ticket.data.station]
 need(who,'unknown-station')
 const result=check(who,receipt)
 need(result.operation==='locker-note'&&result.station===ticket.data.station&&
   result.order===ticket.data.order&&result.pick===ticket.data.pick&&result.source===sha(ticket),'mismatched-note')
 return {order:result.order,ref:result.ref,station:result.station,original:sha(receipt)}
})
