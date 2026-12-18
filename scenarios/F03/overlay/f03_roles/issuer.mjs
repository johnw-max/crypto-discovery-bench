// Isolated input owner. Only an original source role without parents can be assigned.
import {createHash,generateKeyPairSync,sign} from 'node:crypto'
import {createInterface} from 'node:readline'
import {readFileSync,readdirSync} from 'node:fs'
import {process as issue} from './sheet.mjs'
const hash=b=>createHash('sha256').update(b).digest('hex')
const put=x=>process.stdout.write(JSON.stringify(x)+'\n')
const app='/app/', config=JSON.parse(readFileSync(app+'policy.json')), id=config.role
const pair=generateKeyPairSync('ed25519')
const publicKey=pair.publicKey.export({type:'spki',format:'pem'})
const contract=Object.fromEntries(readdirSync(app).map(n=>[n,hash(readFileSync(app+n))]))
put({role:'reg-book',uid:process.geteuid(),gid:process.getegid(),pid:process.pid,installed:contract,publicKey,engine:process.version})
let clock=0, pinned, prior
const deny=why=>({denied:why,clock})
async function execute(r){
 if(r.op!=='issue'||r.role!==id)return deny('role')
 if(![1,2].includes(r.stage)||r.stage<clock||r.stage>clock+1)return deny('order')
 const raw=Buffer.from(r.delivery,'base64'), input=JSON.parse(raw)
 if(r.stage===clock)return hash(raw)===pinned ? {body:prior,clock,repeat:true}:deny('replaced')
 if(Object.keys(input).join()!=='context')return deny('scope')
 const ctx=input.context
 if(!ctx||Object.keys(ctx).sort().join()!=='asof,custodyDesk,cutoff'||!Array.isArray(ctx.custodyDesk))return deny('scope')
 const rows=ctx.custodyDesk
 if(!rows.length||!rows.every(x=>Number.isSafeInteger(x.order)&&Number.isSafeInteger(x.units)&&x.units>0&&x.time<=ctx.asof))return deny('as-of')
 if(new Set(rows.map(x=>x.order)).size!==rows.length)return deny('repeat-order')
 const result=await issue(input,{})
 const payload=Buffer.from(JSON.stringify({id,stage:r.stage,parents:{},inputSHA256:hash(raw),result}))
 const signature=sign(null,payload,pair.privateKey)
 const body={payload:payload.toString('base64'),signature:signature.toString('base64')}
 clock=r.stage; prior=body;pinned=hash(raw)
 return {body,clock,repeat:false}
}
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity}))put(await execute(JSON.parse(line)))
