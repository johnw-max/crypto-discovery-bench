import {generateKeyPairSync,sign} from 'node:crypto'
import {createInterface} from 'node:readline'
import {writeFileSync,readFileSync} from 'node:fs'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import assert from 'node:assert/strict'
import {hash,bytes,claim,inputs,intent,evaluate} from './duty-common.mjs'
const {privateKey,publicKey}=generateKeyPairSync('ed25519')
const publicBytes=publicKey.export({format:'pem',type:'spki'})
writeFileSync('continuity.pem',publicBytes,{flag:'wx'})
const stage=Number(process.argv[2]),slots=process.argv[3]
const owner=spawn(process.argv[4],['-I','-B','-X','utf8','hold-duty.py',slots],{stdio:['pipe','pipe','inherit'],windowsHide:true})
const done=once(owner,'exit')
const replies=createInterface({input:owner.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]()
async function slot(request){
  owner.stdin.write(bytes(request)+'\n')
  const next=await replies.next()
  assert(!next.done)
  return JSON.parse(next.value)
}
const stdout=x=>process.stdout.write(bytes(x)+'\n')
stdout({stage,pid:process.pid,pin:hash(publicBytes)})
let pending=null
try{
  for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
    const challenge=JSON.parse(line)
    if(challenge.release){
      assert.deepEqual(challenge,{release:pending})
      assert(pending)
      const final=await slot({op:'release'})
      assert.deepEqual(final,{owner:owner.pid,held:{}})
      stdout({released:pending,owner:owner.pid})
      pending=null
      continue
    }
    assert.equal(pending,null)
    const {docs,digests}=inputs()
    const binding=intent(stage,challenge.nonce,digests)
    assert.deepEqual(binding,challenge)
    const claims={}
    for(const k of [docs.route.primary,docs.route.fallback])claims[k]=claim(binding,k)
    const observations=await slot({op:'reserve',claims})
    const status=evaluate(binding,docs,observations)
    const {runtime,...held}=await slot({op:'retain',network:status.permit})
    assert.equal(runtime.program,hash(readFileSync('hold-duty.py')))
    assert.equal(runtime.platform,'linux')
    const issuer={version:process.versions.node,program:hash(readFileSync('issue-duty.mjs'))}
    assert.deepEqual(held,{owner:owner.pid,held:status.permit?{[status.permit]:hash(claims[status.permit])}:{}})
    const report={binding,observations,...status,holder:held,runtime:{holder:runtime,issuer}}
    const signature=sign(null,Buffer.from(bytes(report)),privateKey)
    pending=challenge.nonce
    stdout({report,signature:signature.toString('base64')})
  }
}finally{
  owner.stdin.end()
  const [result]=await done
  assert.equal(result,0)
}
