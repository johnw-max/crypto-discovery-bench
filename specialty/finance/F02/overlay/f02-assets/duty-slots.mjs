// Local route admission slots. A planned maintenance holder occupies the same
// resource as a reservation. No prices, money or dependencies leave this machine.
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {createHash} from 'node:crypto'
import assert from 'node:assert/strict'
const parse=k=>JSON.parse(readFileSync(k))
const round=Number(process.argv[2])
const policy=parse('policy.json')
const jobs=parse('maintenance.json')
assert(Number.isSafeInteger(round)&&round>0&&Array.isArray(jobs))
const channels=new Set(Object.values(policy.by_cohort).flatMap(p=>[p.primary,p.fallback]))
const locked=[]
mkdirSync('slots')
for(const network of channels){
  assert.match(network,/^[a-z][a-z0-9-]{0,63}$/)
  mkdirSync(join('slots',network))
}
for(const order of jobs){
  assert(order.stage===round&&channels.has(order.network))
  assert.match(order.ticket,/^[a-zA-Z0-9-]+$/)
  const bytes=JSON.stringify({stage:round,network:order.network,ticket:order.ticket})
  const path=join('slots',order.network,'reservation')
  writeFileSync(path,bytes,{flag:'wx'})
  assert.equal(readFileSync(path,'utf8'),bytes)
  locked.push({network:order.network,sha:createHash('sha256').update(bytes).digest('hex')})
}
console.log(JSON.stringify({stage:round,channels:[...channels],locked,pid:process.pid}))
