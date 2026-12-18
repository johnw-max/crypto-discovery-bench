import {run,need,seal,check,ledger,store,sha} from './basis.mjs'
run(({cart,row,secret})=>{
 const c=check('Orders',cart)
 need(c.operation==='chilled-order'&&c.order===row.order&&c.day===row.day,'wrong-order')
 const db=ledger()
 const prior=db[c.order]
 if(row.action==='hold'){
   need(!row.parent&&row.ref,'invalid-hold')
   if(prior){need(!prior.closed&&row.ref===prior.hold.data.slot,'occupied-or-closed');return prior}
   db[c.order]={hold:seal(secret,{operation:'north-slot',order:c.order,slot:row.ref,day:row.day,source:sha(cart)})}
 }else{
   need(row.action==='cancel'&&row.ref&&prior?.hold?.data.slot===row.parent,'wrong-reservation')
   if(prior.closed){need(prior.closed.data.ref===row.ref,'second-release');return prior}
   prior.closed=seal(secret,{operation:'north-cancel',order:c.order,slot:row.parent,ref:row.ref,source:sha(prior.hold)})
 }
 store(db)
 return db[c.order]
})
