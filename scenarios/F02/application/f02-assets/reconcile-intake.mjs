// The receiver has its own pinned public key, batch assignment and payout extract.
// No operation here changes an account, authorizes a payment or parses a web order.
import {createHash,createPublicKey,verify,constants} from 'node:crypto'
import {readFileSync,writeFileSync,existsSync} from 'node:fs'
export const hash=b=>createHash('sha256').update(b).digest('hex')
function decode(s){
  if(typeof s!=='string'||!s.length||s.length>8192)return null
  const b=Buffer.from(s,'base64')
  return b.toString('base64')===s?b:null
}
const exact=(obj,names)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).sort().join(',')===names.split(' ').sort().join(',')
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)
function parse(buf){
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buf))}
  catch{return null}
}
export function receiver({trust,assignment,payout}){
  const pin=JSON.parse(assignment)
  if(!exact(pin,'batch trusted')||!pin.batch||typeof pin.batch!=='string'||hash(trust)!==pin.trusted)throw Error('unexpected public key or assignment')
  if(!trust.toString('ascii').startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('expected public key only')
  const key=createPublicKey(trust)
  if(key.asymmetricKeyType!=='rsa'||key.asymmetricKeyDetails.modulusLength<2048)throw Error('wrong verification key')
  const options={key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}
  const expectedPayout=hash(payout)
  return (bytes,stage,queue)=>{
    const status={body:hash(bytes),stage,application:'invalid_envelope',signature:null,batch_match:null,table_match:null,record:null}
    const outer=parse(bytes)
    function end(result){status.application=result;return status}
    if(!outer||!Number.isSafeInteger(stage)||outer.stage!==stage||!digest(outer.decision_sha))return status
    if(outer.release==='held'&&exact(outer,'stage release decision_sha'))return end('hold_notice')
    if(outer.release!=='verified')return status
    if(!Object.hasOwn(outer,'signature'))return end('missing_signature')
    if(!exact(outer,'stage release decision_sha payload signature'))return status
    const payload=decode(outer.payload),signature=decode(outer.signature)
    if(!payload||!signature)return end('invalid_encoding')
    status.signature=verify('sha256',payload,options,signature)
    const item=parse(payload)
    // Mismatches in an unauthenticated body are diagnostics only.
    status.batch_match=!!item&&item.batch===pin.batch
    status.table_match=!!item&&item.payout_extract_sha===expectedPayout
    if(!status.signature)return end('signature_rejected')
    if(!exact(item,'stage batch release_signature_suite callback callback_reference clearing_exchange_sha wallet_received_sha payout_extract_sha')||
       item.stage!==stage||item.release_signature_suite!=='RSA-PSS-SHA256'||typeof item.callback!=='string'||!item.callback||
       ![item.callback_reference,item.clearing_exchange_sha,item.wallet_received_sha].every(digest))return end('invalid_instruction')
    if(!status.batch_match)return end('other_batch')
    if(!status.table_match)return end('other_payout')
    if(existsSync(queue))return end('already_recorded')
    // Keep the original instruction for review. Never trust outer descriptive fields in this record.
    const record=Buffer.from(JSON.stringify({stage,batch:item.batch,callback:item.callback,instruction:hash(payload),signedBy:pin.trusted,payout:expectedPayout})+'\n')
    writeFileSync(queue,record,{flag:'wx',mode:0o600})
    status.record=hash(readFileSync(queue))
    if(status.record!==hash(record))throw Error('intake readback')
    return end('recorded_for_review')
  }
}
