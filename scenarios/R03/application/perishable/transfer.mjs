import {run,check,need,sha,seal} from './basis.mjs'
run(({cart,hold,closed,target,secret})=>{
 const origin=check('North',hold),sale=check('Orders',cart)
 need(sale.operation==='chilled-order'&&origin.operation==='north-slot'&&origin.source===sha(cart)&&
      origin.order===sale.order&&target.order===sale.order&&target.action==='hold','different-origin')
 const cancellation=closed?check('North',closed):null
 if(cancellation)need(cancellation.operation==='north-cancel'&&cancellation.source===sha(hold)&&
   cancellation.order===sale.order&&cancellation.slot===origin.slot,'different-release')
 need((cancellation?.ref??'')===target.parent,'different-parent')
 const move={order:sale.order,origin_reservation:origin.slot,release:cancellation?.ref??null}
 return seal(secret,{operation:'move',move,destination:'south',source:sha(hold)})
})
