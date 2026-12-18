// A signer for one existing decision process. Its only inputs are scoped originals.
import {createHash,generateKeyPairSync,verify,sign} from 'node:crypto'
import {readFileSync,readdirSync} from 'node:fs'
import {createInterface} from 'node:readline'
import {process as compute} from './decision-rule.mjs'
const hash=b=>createHash('sha256').update(b).digest('hex'),emit=x=>process.stdout.write(JSON.stringify(x)+'\n')
const {role:id,parents,inputs}=JSON.parse(readFileSync('/app/role.json'))
const pair=generateKeyPairSync('ed25519')
const publicKey=pair.publicKey.export({type:'spki',format:'pem'})
const installed=Object.fromEntries(readdirSync('/app').map(file=>[file,hash(readFileSync('/app/'+file))]))
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
const buf=s=>Buffer.from(s,'base64')
emit({role:id,pid:process.pid,uid:process.geteuid(),gid:process.getegid(),engine:process.version,publicKey,installed})
let pins,clock=0,last,previous
const deny=denied=>({clock,denied})
async function handle(r) {
 if (r.op==='register') {
   if (pins) return deny('already-pinned')
   if (!equal(Object.keys(r.pins),parents)||new Set(Object.values(r.pins)).size!==parents.length) return deny('incorrect-owners')
   pins=r.pins
   return {identity:Object.fromEntries(parents.map(k=>[k,hash(pins[k])]))}
 }
 if (!pins||r.role!==id||r.op!=='process')return deny('purpose')
 if (clock===r.stage && previous===hash(JSON.stringify(r))) return {...last,repeated:true}
 if(r.stage!==clock+1 || r.stage>2)return deny('order')
 if(!equal(Object.keys(r.parents),parents))return deny('parent-set')
 const source=buf(r.input), input=JSON.parse(source)
 if(!equal(Object.keys(input),inputs))return deny('projection')
 const args={},binding={},seen={}
 for(const k of parents) {
    const packet=buf(r.parents[k]),wrapper=JSON.parse(packet),raw=buf(wrapper.payload)
    if(!verify(null,raw,pins[k],buf(wrapper.signature)))return deny('parent-signature')
    const record=JSON.parse(raw)
    if(record.id!==k||record.stage!==r.stage)return deny('parent-window')
    args[k]=record.result
    binding[k]=hash(raw);seen[k]=hash(packet)
 }
 const result=await compute(input,args)
 const bytes=Buffer.from(JSON.stringify({id,stage:r.stage,parents:binding,inputSHA256:hash(source),result}))
 const body={payload:bytes.toString('base64'),signature:sign(null,bytes,pair.privateKey).toString('base64')}
 last={clock:++clock,body,seen,repeated:false}
 previous=hash(JSON.stringify(r))
 return last
}
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity}))emit(await handle(JSON.parse(line)))
