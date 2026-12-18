import {payload,send,requireIt,read,hash,bytes} from './basis.mjs'
import {writeFileSync,existsSync} from 'node:fs'
const {verdict,artifact}=payload(),station=read('station.json')
if(verdict.state!=='verified')send({recorded:false})
else{
 requireIt(verdict.digest===hash(bytes(artifact))&&artifact.product===station.product,'digest changed')
 const record={station:station.station,release:artifact.product,version:artifact.version,hash:verdict.digest}
 const name='inventory.json'
 if(existsSync(name))requireIt(JSON.stringify(read(name))===JSON.stringify(record),'different installed artifact')
 else writeFileSync(name,bytes(record),{flag:'wx'})
 send({recorded:true,inventory:read(name)})
}
