import { readFileSync } from 'node:fs'
import { sign } from 'node:crypto'
import { publish } from './publish.mjs'
const {name,stage,data} = JSON.parse(readFileSync(0, 'utf8'))
const document = publish(data)
if (!document || Array.isArray(document) || typeof document !== 'object') throw Error('expected document')
const message = Buffer.from(JSON.stringify({name,stage,document}))
const signature = sign(null,message,readFileSync('identity.key'))
process.stdout.write(JSON.stringify({name, stage, message:message.toString('base64'), signature:signature.toString('base64')}))
