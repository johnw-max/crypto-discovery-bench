import {createHash} from 'node:crypto'
export function publish({reports}) {
  const runs=reports.map(({batch,digest,version,scope,signer,process,started})=>{
    const entry=[batch,digest,version,scope,signer,process,started]
    const address=createHash('sha384').update(JSON.stringify(entry)).digest('hex')
    return {entry,address}
  })
  return {runs}
}
