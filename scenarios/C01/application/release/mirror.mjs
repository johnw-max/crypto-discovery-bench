import {payload,send,pem,release,hash,bytes,requireIt} from './basis.mjs'
const {bundle,events}=payload()
const arrivals=[]
for(const e of events){
 const paper=bundle[e.artifact]
 const item=release(paper,pem('K-NEW.crt'),pem('witness.crt'))
 requireIt(e.artifact===item.product&&e.chain===item.chain&&e.timestamp_proof===item.witness,'catalog')
 if(['verify','deliver','pack'].includes(e.kind)) arrivals.push({event:e,sha:hash(bytes(paper))})
}
send(arrivals)
