import {run,need,seal} from './basis.mjs'
run(({decline,subsequent,secret})=>{
 need(decline.inventory_state==='awaiting_origin_release'&&decline.reservation===null,'not-a-refusal')
 if(subsequent){
   need(subsequent.order===decline.order,'unrelated-order')
   need(!subsequent.reservation,'already-covered')
 }
 return seal(secret,{operation:'refusal-review',order:decline.order,source:decline.request_token})
})
