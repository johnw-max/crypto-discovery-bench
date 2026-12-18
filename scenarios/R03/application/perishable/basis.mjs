import {readFileSync,existsSync,renameSync,writeFileSync} from 'node:fs'
import {createHash,verify,sign,X509Certificate,constants} from 'node:crypto'
export const load=f=>JSON.parse(readFileSync(f))
export const bytes=x=>Buffer.from(JSON.stringify(x))
export const sha=v=>createHash('sha256').update(bytes(v)).digest('hex')
export function need(ok,msg){if(!ok)throw Error(msg)}
export function run(op){
 let value
 try {value=op(load(0))} catch(e){value={declined:e.message}}
 process.stdout.write(JSON.stringify({pid:process.pid,version:process.version,value}))
}
function opts(key,rsa){return rsa?{key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}:key}
export function seal(key,data,pss=false){
 return {data,signature:sign('sha256',bytes(data),opts(key,pss)).toString('base64')}
}
export function check(alias,token,rsa=false){
 need(token?.signature,'signature-required')
 const key=new X509Certificate(readFileSync(alias+'.crt')).publicKey
 need(key.asymmetricKeyType===(rsa?'rsa':'ec'),'verification-profile')
 need(verify('sha256',bytes(token.data),opts(key,rsa),Buffer.from(token.signature,'base64')),'invalid-signature')
 return token.data
}
export function ledger(){
 return existsSync('register.json')?load('register.json'):{}
}
export function store(state){
 writeFileSync('new-register',bytes(state),{flag:'wx'})
 renameSync('new-register','register.json')
}
export function wire(src,actor,field,stage){
 const raw=Buffer.from(src[field],'base64')
 need(verify(null,raw,readFileSync(actor+'.pem'),Buffer.from(src.signature,'base64')),'invalid-wire')
 const data=JSON.parse(raw)
 need((data.name??data.id)===actor&&data.stage===stage,'wrong-delivery')
 return data
}
