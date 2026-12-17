import {createHash} from 'node:crypto'
export function publish({slot,receipts}) {
  const items = receipts.map(([at,domain,reader,ref,units])=>{
    const fingerprint=createHash('sha256').update([slot,domain,reader,ref,units].join('|')).digest('hex')
    return {at,domain,reader,ref,units,fingerprint}
  })
  return {slot,items}
}
