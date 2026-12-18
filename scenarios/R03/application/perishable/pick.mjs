import {run,load,check,need,sha,seal,store,ledger} from './basis.mjs'
run(({row,reservation,station,secret})=>{
 const policy=load('ticketing.json')
 need(row.action==='pick'&&row.ref&&policy[station],'unlisted-queue')
 const current=policy[station]
 let source
 if(row.parent){
   const grant=check('South',reservation)
   need(grant.operation==='south-slot'&&grant.order===row.order&&grant.ref===row.parent&&current.feed==='allocation','unrelated-pick')
   source=sha(reservation)
 }else{
   need(!reservation&&current.feed==='warehouse-extract','missing-parent')
   source=sha(row)
 }
 const data={operation:'pick-note',order:row.order,pick:row.ref,station,day:row.day,source,feed:current.feed,by:current.key}
 const db=ledger()
 if(db[row.order]){
   need(sha(db[row.order].data)===sha(data),'changed-pick')
   return db[row.order]
 }
 db[row.order]=seal(secret,data,current.scheme==='PSS')
 store(db)
 return db[row.order]
})
