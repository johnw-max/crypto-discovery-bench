import {readFileSync} from 'node:fs'
import {createHash,X509Certificate,verify as check,constants} from 'node:crypto'
export const bytes=value=>Buffer.from(JSON.stringify(value))
export const hash=buf=>createHash('sha256').update(buf).digest('hex')
export const read=p=>JSON.parse(readFileSync(p))
export const payload=()=>read(0)
export const requireIt=(ok,why)=>{if(!ok)throw Error(why)}
export const send=value=>process.stdout.write(JSON.stringify({pid:process.pid,version:process.versions.node,value}))
export const stamp=()=>new Date().toISOString()
export const opts=(key,kind)=>kind==='rsa'?{key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}:key
export function verify(item,cert,kind,at){
 const leaf=new X509Certificate(cert)
 requireIt(leaf.publicKey.asymmetricKeyType===kind,'key kind')
 const t=Date.parse(at)
 requireIt(t>=Date.parse(leaf.validFrom)&&t<Date.parse(leaf.validTo),'time proof outside validity')
 requireIt(check('sha256',bytes(item.data),opts(leaf.publicKey,kind),Buffer.from(item.sig,'base64')),'signature')
 return item.data
}
export function release(edition,pin,witness){
 const data=edition.file,token=edition.stamp
 const seen=verify(token,witness,'ec',token.data.time)
 const item=verify(data,pin,data.data.issuer==='K-OLD'?'rsa':'ec',seen.time)
 requireIt(seen.purpose==='release-time' && seen.digest===hash(bytes(item))&&seen.signature===hash(Buffer.from(data.sig,'base64')),'unbound time proof')
 requireIt(item.witness===seen.reference&&item.event===seen.event,'wrong time reference')
 return item
}
export const pem=file=>readFileSync(file,'utf8')
