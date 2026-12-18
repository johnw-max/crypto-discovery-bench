import {run,load,check,need,sha,seal,store,ledger} from './basis.mjs'
run(({ticket,row,secret})=>{
 const profile=load('reader.json')
 const current=load('issuers.json')
 const signer=ticket.data.by
 need(Object.hasOwn(current,signer),'unlisted-key')
 const pick=check(signer,ticket,current[signer]==='PSS')
 need(pick.operation==='pick-note'&&pick.station===profile.station&&pick.order===row.order&&pick.pick===row.parent&&
   row.action==='locker'&&pick.day===row.day,'wrong-collection')
 const token={operation:'locker-note',station:profile.station,ref:row.ref,pick:row.parent,order:row.order,source:sha(ticket)}
 const db=ledger()
 if(db[row.order]){
   need(sha(db[row.order].data)===sha(token),'duplicate-change')
   return db[row.order]
 }
 db[row.order]=seal(secret,token)
 store(db)
 return db[row.order]
})
