import {payload,send,bytes,hash,requireIt,read} from './basis.mjs'
import {writeFileSync} from 'node:fs'
const {shipments,requests,bundles}=payload()
const channel=read('client.json').channel
const packages=[]
for(const job of requests.filter(e=>e.channel===channel&&e.kind==='pack')){
 const given=shipments.filter(x=>x.event.channel===channel&&x.event.artifact===job.artifact)
 requireIt(given.length===1&&given[0].sha===hash(bytes(bundles[job.artifact])),'package discrepancy')
 const content=bytes({payload:bundles[job.artifact],checkout:given[0].event})
 writeFileSync('prepared.json',content,{flag:'wx'})
 packages.push({product:job.artifact,sha:hash(content)})
}
send({packages})
