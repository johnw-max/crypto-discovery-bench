import {readFileSync,existsSync} from 'node:fs'
import {createHash} from 'node:crypto'
import assert from 'node:assert/strict'
export const hash=x=>createHash('sha256').update(x).digest('hex')
export const bytes=x=>JSON.stringify(x)
export const names=['request','route','policy','decision-policy','roster','maintenance','delegation']
export function inputs(){
  const docs={},digests={}
  for(const name of names){
    const f=name+'.json'
    const data=name==='delegation'&&!existsSync(f)?null:readFileSync(f)
    digests[name]=data?hash(data):null
    docs[name]=data?JSON.parse(data):null
  }
  const {request,route,policy}=docs
  const pair=policy.by_cohort[request.cohort]
  assert.deepEqual(route,{request_id:request.id,primary:pair.primary,fallback:pair.fallback})
  assert.notEqual(pair.primary,pair.fallback)
  for(const key of [pair.primary,pair.fallback])assert.match(key,/^[a-z][a-z0-9-]{0,63}$/)
  return {docs,digests}
}
export function intent(stage,nonce,digests){
  assert(Number.isSafeInteger(stage)&&stage>0)
  assert.match(nonce,/^[0-9a-f]{64}$/)
  return {usage:'local-route-duty/v1',stage,nonce,inputs:digests}
}
export function claim(binding,network){
  return bytes({network,...binding})
}
export function evaluate(binding,docs,observations){
  const {request,route,maintenance,roster,delegation:grant}=docs
  const {primary,fallback}=route
  const health={}
  for(const network of [primary,fallback]){
    const entry=observations[network]
    const scheduled=maintenance.filter(j=>j.network===network&&j.stage===binding.stage)
    const held=scheduled.length===1?scheduled[0]:null
    if(scheduled.length===0&&entry?.operation==='reserved'&&entry.sha===hash(claim(binding,network))){
      health[network]='available'
    }else if(held&&entry?.operation==='occupied'&&entry.sha===hash(bytes({stage:binding.stage,network,ticket:held.ticket}))){
      health[network]='maintenance'
    }else{
      health[network]='unknown'
    }
  }
  const current=grant&&grant.stage===binding.stage&&grant.cohort===request.cohort&&
    grant.owner===roster.owner&&grant.host===roster.host&&grant.role===roster.role&&
    grant.owner&&grant.host&&grant.role
  const main=current&&grant.action==='cover'&&grant.network===primary&&
    health[primary]==='available'&&health[fallback]!=='unknown'&&grant.ticket===null
  const reserve=current&&grant.action==='substitute'&&grant.network===fallback&&
    grant.replaces===primary&&health[primary]==='maintenance'&&health[fallback]==='available'&&
    maintenance.some(j=>j.network===primary&&j.stage===binding.stage&&j.ticket===grant.ticket)
  health.local_duty_approved=Boolean(reserve)
  return {health,permit:main?primary:reserve?fallback:null}
}
