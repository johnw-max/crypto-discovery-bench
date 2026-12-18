import {writeFileSync,readFileSync} from 'node:fs'
import {payload,read,release,pem,requireIt,send,hash,bytes} from './basis.mjs'
const {channel}=read('client.json')
const {previous,requests,shipments,approvals,materials}=payload()
const jobs=requests.filter(x=>x.channel===channel)
let active=previous||null
const accepted=[]
for(const job of jobs){
 const row=approvals.find(x=>x.channel===channel&&x.artifact===job.artifact&&x.kind===job.kind&&x.at===job.at)
 if(!row?.authorized){accepted.push({kind:job.kind,changed:false,missing:row?.missing??[]});continue}
 const transit=shipments.filter(x=>x.event.channel===(job.kind==='activate'?'managed':channel)&&x.event.artifact===job.artifact&&x.event.at<=job.at&&x.event.kind===(job.kind==='activate'?'deliver':job.kind))
 requireIt(transit.length===1&&transit[0].sha===hash(bytes(materials[job.artifact])),'delivery')
 const item=release(materials[job.artifact],pem('K-NEW.crt'),pem('witness.crt'))
 requireIt(item.product===job.artifact&&item.chain===job.chain&&item.witness===job.timestamp_proof,'wrong build')
 if(job.kind==='activate')active=item.product
 accepted.push({kind:job.kind,changed:job.kind==='activate',artifact:item.product})
}
if(previous!==undefined&&active!==null){
 writeFileSync('population.json',bytes({channel,active}),{flag:'wx'})
 requireIt(JSON.parse(readFileSync('population.json')).active===active,'fleet journal mismatch')
}
send({channel,active,accepted})
