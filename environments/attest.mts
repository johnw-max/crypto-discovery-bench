/* Read-side audit of an index. The envelope authenticates the document only. */
import { createHash, createPublicKey, verify, X509Certificate } from 'node:crypto'
import {readFileSync} from 'node:fs'
type Mail = { signature: string, message: string, name: string, stage: number }
const envelope:Mail=JSON.parse(readFileSync('inbox.json','utf8'))
const original=Buffer.from(envelope.message,'base64')
const seal=Buffer.from(envelope.signature,'base64')
const key=createPublicKey(readFileSync('sender.pem'))
const payload=JSON.parse(original.toString('utf8'))
if (!verify(null,original,key,seal) || envelope.name!==payload.name || payload.stage!==envelope.stage) throw Error('unverified dossier')
const index=readFileSync(0)
JSON.parse(index.toString('utf8'))
const digest=createHash('sha384').update(index).digest('hex')
const input=createHash('sha256').update(original).digest('hex')
const stamp=new X509Certificate(readFileSync('receipt.crt'))
const receipt=readFileSync('receipt.sig')
if (!verify('sha256',index,stamp.publicKey,receipt)) throw Error('unverified index')
const identity=createHash('sha256').update(stamp.publicKey.export({type:'spki',format:'der'})).digest('hex')
process.stdout.write(JSON.stringify({input,digest,identity,stage:payload.stage}))
