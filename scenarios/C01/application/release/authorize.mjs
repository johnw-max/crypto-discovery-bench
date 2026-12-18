import {payload,send,read} from './basis.mjs'
const policy=read('delegation.json')
const {events,signals}=payload()
const decisions=events.map(job=>{
 const {channel,kind,at,artifact}=job
 const good=policy.permits.find(p=>p.channel===channel&&p.action===kind&&p.product===artifact&&p.start<=at&&at<p.end)
 const missing=(policy.prerequisites[channel]??[]).filter(x=>!signals.includes(x))
 return {channel,kind,artifact,at,authorized:!!good&&!missing.length,missing}
})
send(decisions)
