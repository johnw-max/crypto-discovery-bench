// Local merchant asynchronous return, keyed to one signed relay notice.
import {createHash,createPublicKey,verify} from 'node:crypto'
import assert from 'node:assert/strict'
export const hash=b=>createHash('sha256').update(b).digest('hex')
export function openWindow({notice,signature,key,task}){
  const trusted=createPublicKey(key.toString('ascii').replaceAll('\r',''))
  assert.equal(trusted.asymmetricKeyType,'ed25519')
  assert.ok(verify(null,notice,trusted,signature),'unverified callback document')
  const {stage,name,document}=JSON.parse(notice)
  assert.equal(stage,task.stage)
  assert.equal(name,task.sender)
  const candidates=document.receipts.filter(x=>x.id===task.capture&&x.queue===task.queue&&x.channel===task.channel)
  assert.equal(candidates.length,1)
  const callback=candidates[0]
  assert.equal(callback.relay_reference,task.reference)
  assert.ok(typeof task.merchant==='string'&&task.merchant.length>0&&task.channel==='wallet')
  const sent=new Map()
  return ({reference,row})=>{
    const body=row===null?null:Buffer.from(row,'base64')
    if(body!==null)assert.equal(body.toString('base64'),row)
    const before=sent.size
    const close=(state,dispatch=null)=>({reference,state,before,after:sent.size,body:body?hash(body):null,dispatch})
    if(!callback.verified_at)return close('pending')
    if(!body)return close('missing')
    if(reference!==callback.relay_reference)return close('wrong_reference')
    const text=body.toString('utf8')
    if(!/^[a-zA-Z0-9_-]+,wallet,[a-zA-Z0-9_-]+,[1-9][0-9]*,captured\r?\n$/.test(text))return close('invalid_row')
    const [merchant,channel,capture]=text.split(',')
    if(merchant!==task.merchant||channel!==task.channel||capture!==task.capture)return close('wrong_event')
    const k=JSON.stringify([merchant,channel,capture])
    const value=hash(body)
    if(sent.has(k))return close(sent.get(k)===value?'duplicate':'conflict')
    sent.set(k,value)
    return close('released',body.toString('base64'))
  }
}
