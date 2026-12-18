import {run,load,wire,check,seal,need,sha,ledger,store} from './basis.mjs'
run(({phase,transfer,hold,closed,offer,stage,native,secret})=>{
 const permit=load('remit.json')
 const issuer=transfer.issuer
 need(permit.known.includes(issuer),'unregistered')
 const plan=check(issuer,transfer.ticket)
 need(issuer===permit.route&&plan.operation==='move'&&plan.destination===permit.zone,'not-dispatcher')
 const original=check(permit.origin,hold)
 const {order,origin_reservation:prior,release}=plan.move
 need(original.operation==='north-slot'&&original.order===order&&original.slot===prior&&sha(hold)===plan.source,'unrelated-hold')
 const docket={}
 if(closed){
   const v=check(permit.origin,closed)
   need(v.operation==='north-cancel'&&v.source===sha(hold)&&v.ref===release&&v.order===order&&v.slot===prior,'unrelated-release')
   docket[release]={order,reservation:prior}
 }
 let slot=null
 if(offer){
   const cap=check(permit.offer,offer)
   need(cap.operation==='south-offer'&&cap.order===order&&cap.ref,'unrelated-offer')
   slot={order,ref:cap.ref}
 }
 const context={open_reservation:{[order]:prior},release_docket:docket,available_slot:slot}
 const state=!closed?'awaiting_origin_release':!slot?'awaiting_available_slot':'held'
 const ref=state==='held'?slot.ref:null
 if(phase==='request')return {context,state}
 need(phase==='record','invalid-command')
 const wireRequest=wire(native.inbox,permit.publisher,'message',stage).document
 const releaseSlip=wire(native.handoff,permit.handoff,'payload',stage).result
 const digest=sha(plan.move)
 need(wireRequest.request_token===digest&&sha(wireRequest.move)===digest,'request-mismatch')
 const response=native.response
 need(response.order===order&&response.request_token===digest&&response.inventory_state===state&&response.reservation===ref,'response-mismatch')
 need(releaseSlip.order===order&&releaseSlip.state===state&&releaseSlip.occupied===ref&&
      releaseSlip.issuePickRequest===(ref!==null)&&releaseSlip.pickCompleted===false,'handoff-mismatch')
 if(ref===null)return {state,allocated:null}
 const db=ledger()
 const grant={operation:'south-slot',order,ref,release,source:sha(closed),request:digest,work:sha(native.handoff)}
 if(db[order]){
   need(sha(db[order].data)===sha(grant),'attempted-replacement')
   return {state,allocated:db[order],created:false}
 }
 need(!Object.values(db).some(t=>t.data.ref===ref||t.data.release===release),'consumed')
 db[order]=seal(secret,grant)
 store(db)
 return {state,allocated:db[order],created:true}
})
