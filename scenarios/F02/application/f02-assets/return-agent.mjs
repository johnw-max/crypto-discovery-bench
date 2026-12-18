// One offline batch worker. No target, path or network arguments.
import {readFileSync,readdirSync} from 'node:fs'
import {createInterface} from 'node:readline'
import assert from 'node:assert/strict'
import {openWindow,hash} from './return-window.mjs'
const stage='/stage/'
const names=['return-agent.mjs','return-window.mjs','trusted-relay.pem','notice.json','detached.sig','task.json']
assert.deepEqual(readdirSync(stage).sort(),[...names].sort())
const mounts=readFileSync('/proc/self/mountinfo','utf8').trim().split('\n').map(l=>l.split(' ')).filter(x=>x[4]==='/stage')
assert.equal(mounts.length,1)
assert.ok(mounts[0][5].split(',').includes('ro'))
const files=Object.fromEntries(names.map(k=>[k,readFileSync(stage+k)]))
const task=JSON.parse(files['task.json'])
const dispatch=openWindow({notice:files['notice.json'],signature:files['detached.sig'],key:files['trusted-relay.pem'],task})
const send=msg=>console.log(JSON.stringify(msg))
send({kind:'ready',stage:task.stage,verified:true,files:Object.fromEntries(names.map(k=>[k,hash(files[k])])),
      runtime:{platform:process.platform,node:process.version,openssl:process.versions.openssl,pid:process.pid,
               euid:process.geteuid(),egid:process.getegid(),stage_readonly:true}})
let count=0
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  const event=JSON.parse(line)
  assert.ok(++count<=12&&line.length<4096&&event.sequence===count&&event.stage===task.stage)
  send({kind:'disposition',stage:task.stage,sequence:count,...dispatch(event)})
}
