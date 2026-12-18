import {readFileSync} from 'node:fs'
import {sign,verify,constants,X509Certificate,createHash} from 'node:crypto'
export const load=f=>JSON.parse(readFileSync(f))
export const bytes=x=>Buffer.from(JSON.stringify(x))
export const digest=(x,alg='sha256')=>createHash(alg).update(x).digest('hex')
export function requireThat(ok,reason){if(!ok)throw Error(reason)}
export function time(clock) {
  requireThat(/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(clock),'invalid-clock')
  const [h,m]=clock.split(':').map(Number)
  return 60*h+m
}
function scheme(key,alg){
  if(alg==='PSS')return {key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}
  return key
}
export function signed(data,secret,alg='EC') {
  return {data,signature:sign(alg==='ML-DSA-65'?null:'sha256',bytes(data),scheme(secret,alg)).toString('base64')}
}
export function valid(token,alias,alg='EC'){
  requireThat(token && token.signature,'no-signature')
  const k=new X509Certificate(readFileSync(alias+'.crt')).publicKey
  requireThat(k.asymmetricKeyType===(alg==='PSS'?'rsa':alg==='ML-DSA-65'?'ml-dsa-65':'ec'),'unexpected-key')
  requireThat(verify(alg==='ML-DSA-65'?null:'sha256',bytes(token.data),scheme(k,alg),Buffer.from(token.signature,'base64')),'bad-signature')
  return token.data
}
export function run(op){
  const input=load(0)
  let value
  try{value=op(input)}
  catch(err){value={declined:err.message}}
  process.stdout.write(JSON.stringify({value,pid:process.pid,version:process.version}))
}
