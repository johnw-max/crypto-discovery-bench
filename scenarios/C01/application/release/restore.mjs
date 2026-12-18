import {payload,read,send,hash,bytes,pem,verify,release} from './basis.mjs'
const {at,delivery,index,cache}=payload()
const ticket=read('station.json')
function review(){
 if(at<ticket.fromTime||at>=ticket.untilTime)return {state:'hold',reason:'window'}
 const m=verify(index,pem('K-REC.crt'),'ec',index.data.time)
 if(m.purpose!=='recovery-index'||m.manifest!==ticket.manifest||m.product!==ticket.product||m.chain!==ticket.chain)
   return {state:'hold',reason:'manifest'}
 if(!delivery||delivery.kind!=='delivery') return {state:'waiting',reason:'original'}
 const loc=delivery.locator
 if(loc.chain!==m.chain||loc.product!==m.product||loc.witness!==m.witness||loc.label!==hash(bytes([loc.product,loc.chain,loc.witness])))return {state:'hold',reason:'locator'}
 const proof=cache[String(m.witness)]
 if(!proof)return {state:'quarantine',reason:'local-time-witness'}
 const contents={artifact:bytes(delivery.original.data),original:Buffer.from(delivery.original.sig,'base64'),timestamp:bytes(proof)}
 if(Object.keys(m.files).length!==3||Object.entries(contents).some(([k,v])=>hash(v)!==m.files[k]))return {state:'hold',reason:'manifest digest'}
 const original=release({file:delivery.original,stamp:proof},pem('K-OLD.crt'),pem('witness.crt'))
 if(original.product!==m.product||original.chain!==m.chain||original.witness!==m.witness)return {state:'hold',reason:'different issue'}
 return {state:'verified',digest:m.files.artifact,version:original.version}
}
let answer
try{answer=review()}catch(err){answer={state:'hold',reason:err.message}}
send(answer)
