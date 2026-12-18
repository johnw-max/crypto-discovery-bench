import {readFileSync,writeFileSync,mkdirSync,existsSync} from 'node:fs'
import {verify,createPublicKey,randomBytes} from 'node:crypto'
import assert from 'node:assert/strict'
import {join} from 'node:path'
import {hash,bytes,claim,intent,inputs,evaluate} from './duty-common.mjs'
const mode=process.argv[2],stage=Number(process.argv[3])
const {docs,digests}=inputs()
const keyBytes=readFileSync('trusted-duty.pem')
const key=createPublicKey(keyBytes)
assert.equal(key.asymmetricKeyType,'ed25519')
const print=v=>console.log(bytes(v))
if(mode==='challenge'){
  const challenge=intent(stage,randomBytes(32).toString('hex'),digests)
  writeFileSync('challenge.json',bytes(challenge))
  print(challenge)
}else{
  assert(['consume','inspect'].includes(mode))
  const {report,signature}=JSON.parse(readFileSync('envelope.json'))
  const result={signed:false,eligible:false,pin:hash(keyBytes),pid:process.pid}
  function decide(){
    if(!verify(null,Buffer.from(bytes(report)),key,Buffer.from(signature,'base64')))return 'signature'
    result.signed=true
    const challenge=JSON.parse(readFileSync('challenge.json'))
    const binding=intent(stage,challenge.nonce,digests)
    if(bytes(challenge)!==bytes(binding))return 'local-context'
    if(bytes(report.binding)!==bytes(binding))return 'wrong-binding'
    const expected=evaluate(binding,docs,report.observations)
    if(!expected.permit)return 'not-delegated-or-not-ready'
    if(report.permit!==expected.permit||bytes(report.health)!==bytes(expected.health))return 'disposition'
    if(mode==='consume'){
      if(existsSync('spent/'+binding.nonce))return 'spent'
      const token=hash(claim(binding,expected.permit))
      if(!report.holder||report.holder.held[expected.permit]!==token)return 'unbound-hold'
      const reservation=join(process.argv[4],expected.permit,'reservation')
      try{
        if(hash(readFileSync(reservation))!==token)return 'lost-hold'
      }catch{return 'lost-hold'}
      result.reservation=token
      mkdirSync('spent',{recursive:true})
      try{writeFileSync('spent/'+binding.nonce,hash(signature),{flag:'wx'})}
      catch(e){if(e.code==='EEXIST')return 'spent';throw e}
    }
    result.eligible=true
    result.health=expected.health
    result.permit=expected.permit
    result.inputs=digests
    return 'matched'
  }
  const reason=decide()
  print({...result,reason})
}
