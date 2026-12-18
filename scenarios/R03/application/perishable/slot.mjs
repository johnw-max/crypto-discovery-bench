import {run,need,seal} from './basis.mjs'
run(({row,secret})=>{
 need(row.action==='hold'&&row.order&&row.ref,'invalid-slot')
 return seal(secret,{operation:'south-offer',order:row.order,ref:row.ref})
})
