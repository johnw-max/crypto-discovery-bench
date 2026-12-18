import {run,need,seal,ledger,store} from './basis.mjs'
run(({order,day,secret})=>{
 need(order&&day,'empty-cart')
 const state=ledger()
 if(state[order]){need(state[order].data.day===day,'different-day');return state[order]}
 state[order]=seal(secret,{operation:'chilled-order',order,day})
 store(state)
 return state[order]
})
