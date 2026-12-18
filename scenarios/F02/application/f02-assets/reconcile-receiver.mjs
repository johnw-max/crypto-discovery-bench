// Single local synthetic recipient. No target or file arguments.
import {readFileSync,writeFileSync,existsSync,lstatSync} from 'node:fs'
import {request} from 'node:https'
import {createConnection} from 'node:net'
import assert from 'node:assert/strict'
import {receiver,hash} from './reconcile-intake.mjs'

const load=f=>readFileSync('/stage/'+f)
const mounts=readFileSync('/proc/self/mountinfo','utf8').trim().split('\n').map(s=>s.split(' ')).filter(f=>f[4]==='/stage')
assert.equal(mounts.length,1)
assert.ok(mounts[0][5].split(',').includes('ro'))
const markers={}
for(const key of ['clearing','workshop','reconcile']){
  const file='mark-'+key+'.json'
  const stat=lstatSync('/stage/'+file,{throwIfNoEntry:false})
  if(key==='reconcile'){
    assert.ok(stat?.isFile()&&stat.size<1024)
    markers[key]=hash(load(file))
  } else {
    assert.equal(stat,undefined)
    markers[key]='not_mounted'
  }
}
const stage=JSON.parse(load('mark-reconcile.json')).stage
const processIdentity={role:'reconcile',pid:process.pid,euid:process.geteuid(),egid:process.getegid(),markers,stage_readonly:true,
  application:hash(load('app.mjs')),boundary:hash(load('reconcile-intake.mjs'))}
const trust=load('trusted-clearing-public.pem'),assignment=load('assignment.json'),payout=load('payout.csv')
const service=receiver({trust,assignment,payout})
const tls={ca:load('ca.pem'),cert:load('role.pem'),key:load('test.key'),rejectUnauthorized:true,minVersion:'TLSv1.2'}
const queue='/tmp/review.json'
const installed={node:process.version,openssl:process.versions.openssl,platform:process.platform,
  files:Object.fromEntries(['app.mjs','reconcile-intake.mjs','trusted-clearing-public.pem','assignment.json','payout.csv'].map(k=>[k,hash(load(k))]))}
const refused=await new Promise((resolve,reject)=>{
  const s=createConnection({host:'clearing',port:8444,family:4})
  s.setTimeout(3000,()=>s.destroy(new Error('test port timeout')))
  s.once('connect',()=>{s.destroy();reject(Error('unexpected service'))})
  s.once('error',e=>e.code==='ECONNREFUSED'?resolve('observed_tcp_refused'):reject(e))
})
function fetchCurrent(){
  return new Promise((resolve,reject)=>{
    const q=request({host:'clearing',port:8443,path:'/release',method:'GET',family:4,agent:false,servername:'clearing',...tls},res=>{
      try{
        assert.ok(res.socket.authorized)
        assert.equal(res.statusCode,200)
        const server_cert_der_sha=hash(res.socket.getPeerCertificate().raw)
        const tlsVersion=res.socket.getProtocol()
        const more=res.headers['x-remaining']
        assert.match(more,/^[0-7]$/)
        const chunks=[]
        res.on('error',reject)
        res.on('data',b=>chunks.push(b))
        res.once('end',()=>{
          const data=Buffer.concat(chunks)
          if(!res.complete||data.length<1||data.length>12288)return reject(Error('invalid delivery'))
          resolve({data,remaining:Number(more),status:res.statusCode,server_cert_der_sha,tls:tlsVersion})
        })
      }catch(e){res.destroy();reject(e)}
    })
    q.setTimeout(8000,()=>q.destroy(Error('private delivery timeout')))
    q.once('error',reject)
    q.end()
  })
}
const items=[]
let count=null
for(let seq=1;seq<=8;seq++){
  const {data,remaining,...wire}=await fetchCurrent()
  if(count===null)count=seq+remaining
  assert.equal(count,seq+remaining)
  const saved='/tmp/incoming-'+seq+'.bin'
  writeFileSync(saved,data,{flag:'wx'})
  const bytes=readFileSync(saved)
  const before=existsSync(queue)?hash(readFileSync(queue)):null
  const result=service(bytes,stage,queue)
  const after=existsSync(queue)?hash(readFileSync(queue)):null
  items.push({seq,remaining,...wire,body_sha:hash(bytes),bytes:bytes.length,received_b64:bytes.toString('base64'),before,result,after})
  if(!remaining)break
}
const last=items.at(-1)
assert.equal(last.remaining,0)
const {status,server_cert_der_sha,tls:version,bytes,body_sha}=last
const received_b64=last.received_b64
const intake_b64=existsSync(queue)?readFileSync(queue).toString('base64'):null
console.log(JSON.stringify({process:processIdentity,status,bytes,body_sha,received_b64,server_cert_der_sha,pid:process.pid,tls:version,
  control_port:8444,control_state:refused,installed,items,intake_b64}))
