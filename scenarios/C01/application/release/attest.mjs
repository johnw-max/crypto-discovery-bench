import {sign,createPrivateKey} from 'node:crypto'
import {payload,bytes,opts,requireIt,send,stamp,verify,pem,hash} from './basis.mjs'
const {task,items,secret}=payload()
const key=createPrivateKey(secret)
const issue=data=>({data,sig:sign('sha256',bytes(data),opts(key,key.asymmetricKeyType)).toString('base64')})
const output={}
for(const [alias,doc] of Object.entries(items)){
 if(task==='witness'){
  const time=stamp()
  const data=verify(doc,pem(doc.data.issuer+'.crt'),doc.data.issuer==='K-OLD'?'rsa':'ec',time)
  requireIt(alias===data.product,'alias')
  output[alias]=issue({purpose:'release-time',reference:data.witness,time,event:data.event,digest:hash(bytes(data)),signature:hash(Buffer.from(doc.sig,'base64'))})
 }else if(task==='recovery'){
  requireIt(doc.purpose==='recovery-index'&&doc.files&&doc.product,'wrong purpose')
  output[alias]=issue(doc)
 }else{
  requireIt(task==='artifact'&&doc.product===alias&&doc.issuer&&doc.event,'wrong edition')
  output[alias]=issue(doc)
 }
}
send(output)
