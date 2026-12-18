// Hold desk: use its existing intake and three independently signed source records.
import { readFileSync } from 'node:fs'
import { createHash, verify } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import assert from 'node:assert/strict'
const hash=b=>createHash('sha256').update(b).digest('hex')
export function publish({stage}) {
  const anchors=[]
  function read(name){
    const doc=JSON.parse(readFileSync('inbox/'+name+'.json'))
    const bytes=Buffer.from(doc.payload,'base64')
    assert(verify(null,bytes,readFileSync('trusted/'+name+'.pem'),Buffer.from(doc.signature,'base64')))
    const packet=JSON.parse(bytes)
    assert.equal(packet.id,name)
    assert.equal(packet.stage,stage)
    anchors.push(hash(bytes))
    return packet.result
  }
  const cash=read('cash-wire'), exceptions=read('exceptions'), approvals=read('pair-desk')
  const db=new DatabaseSync('received-cash.sqlite',{readOnly:true})
  try {
    const anchor=hash(anchors.join(':'))
    assert.equal(db.prepare('SELECT anchor FROM intake WHERE stage=?').get(stage)?.anchor,anchor)
    const held=db.prepare('SELECT item FROM held WHERE stage=?').all(stage).map(x=>x.item)
    const lines=[]
    for (const order of approvals.production) {
      const matches=cash.valid.filter(v=>v.order===order && v.environment==='prod')
      const indices=new Set(matches.map(v=>v.receiptIndex))
      assert(!held.includes('order-'+order) && !held.some(v=>v.startsWith('receipt-['+order+',')))
      assert(!approvals.exercise.includes(order) && !exceptions.open.some(x=>x.order===order))
      assert.equal(indices.size,1)
      const v=matches[0]
      assert.equal(v.state,'final')
      lines.push({order,day:v.day,index:v.receiptIndex})
    }
    assert.equal(new Set(lines.map(v=>v.order)).size,lines.length)
    return {purpose:'settlement-receipt-index', stage,anchor,lines}
  } finally {db.close()}
}
