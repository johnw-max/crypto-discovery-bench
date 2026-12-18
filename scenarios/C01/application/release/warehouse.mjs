import {payload,send,bytes,hash,requireIt,release,pem,read} from './basis.mjs'
import {verify} from 'node:crypto'
const {delivery,review,edition,stage}=payload()
function open(x,key){
 const data=Buffer.from(x.payload,'base64')
 requireIt(verify(null,data,pem(key),Buffer.from(x.signature,'base64')),'envelope signature')
 return JSON.parse(data)
}
const msg=open({payload:delivery.message,signature:delivery.signature},'sender.pem'),verdict=open(review,'review.pem')
requireIt(msg.stage===stage&&verdict.stage===stage&&verdict.id==='restore-review','handoff stage')
const request=read('ticket.json')
requireIt(msg.name===request.archive&&verdict.result.manifest===request.manifest,'route')
const candidates=msg.document.archiveTransfers.filter(x=>x.product===request.product)
const item=candidates[0]
const no=(cause)=>({kind:'deferred',cause})
let result
if(candidates.length!==1)result=no('multiplicity')
else if(item.label!==hash(bytes([item.product,item.chain,item.witness])))result=no('label')
else if(verdict.result.state!=='ready-to-verify-original'||verdict.result.matchingCopies!==1||verdict.result.missing.length)result=no('chain review')
else{
 const original=release(edition,pem('K-OLD.crt'),pem('witness.crt'))
 requireIt(original.product===item.product&&item.chain===original.chain&&original.witness===item.witness,'archive mismatch')
 result={kind:'delivery',locator:item,original:edition.file}
}
send(result)
