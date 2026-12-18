import {readFileSync,existsSync,writeFileSync,renameSync} from 'node:fs'
import {verify} from 'node:crypto'
import {run,load,requireThat as need,valid,time,digest,bytes} from './basis.mjs'
function opened(record,field,alias,stage){
 const raw=Buffer.from(record[field],'base64')
 need(verify(null,raw,readFileSync(alias+'.pem'),Buffer.from(record.signature,'base64')),'broken-delivery')
 const data=JSON.parse(raw)
 need(data.stage===stage&&(field==='message'?data.name:data.id)===alias,'wrong-stage')
 return data
}
const eq=(a,b)=>bytes(a).equals(bytes(b))
const tuple=(b,c,u)=>JSON.stringify([b,c,u])
run(({stage,asOf,dispatch,notices,report,replyBook,advice,receipts,files,exposure})=>{
 const terms=load('contracts.json')
 const grants=load('permissions.json')
 const ledger='postings.json'
 const old=existsSync(ledger)?load(ledger):{}
 const pending={},replies=new Map(),amounts={},totals={},balances=[]
 const sent=opened(notices,'message','n135',stage).document.notices
 const response=opened(replyBook,'payload','reply-book',stage).result.rows
 const summary=opened(report,'payload','batch-reconcile',stage).result
 const rows=new Map()
 for(const r of sent){
   const {contract,currency,batch,amount,transfer}=r
   const cfg=terms[contract],key=tuple(batch,contract,currency)
   need(cfg?.currency===currency&&Number.isSafeInteger(amount)&&amount>0,'batch-terms')
   need(!rows.has(batch),'batch-collision')
   need(digest(bytes([contract,currency,batch,amount]),'sha384')===transfer,'notice-digest')
   need(time(dispatch[key])<=time(asOf),'not-dispatched')
   if(cfg.inspection==='signed'){
     const doc=valid(files[key],cfg.fileKey,'PSS')
     need(eq(doc,{operation:'billing-file',network:cfg.network,batch,contract,currency,amount}),'different-file')
   }
   rows.set(batch,r)
   totals[currency]=(totals[currency]||0)+amount
 }
 need(rows.size>0&&rows.size===summary.rows.length&&rows.size===Object.keys(receipts.batches).length,'population')
 need(exposure.length===Object.keys(totals).length&&Object.keys(totals).every(c=>exposure.find(s=>s.currency===c)?.amountMinor===String(totals[c])),'dispatch-index')
 for(const token of advice){
   const {issuer}=token.data
   const grant=grants.find(g=>g.id===issuer)
   need(grant,'unknown-peer')
   const {channel,network,row,at,day}=valid(token,issuer)
   const [batch,contract,currency,state,amount]=row, cfg=terms[contract]
   need(channel==='settlement'&&grant.channel===channel,'wrong-channel')
   need(cfg?.network===network&&grant.network===network&&cfg.currency===currency,'different-agreement')
   need(grant.actions.includes(state)&&issuer===(state==='approved'?cfg.approver:cfg.clerk),'not-authorized')
   const key=tuple(batch,contract,currency)
   const rowMatch=rows.get(batch)
   if(!rowMatch){
      need(day===-1,'unmatched-current')
      continue
   }
   need(key===tuple(batch,rowMatch.contract,rowMatch.currency),'wrong-contract')
   need(day===0&&time(at)>=time(dispatch[key])&&time(at)<=time(asOf),'invalid-period')
   need(!replies.has(key),'ambiguous')
   need(state==='approved'?amount===rowMatch.amount:state==='received'&&amount===null,'amount-conflict')
   replies.set(key,{state,at,digest:digest(bytes(token))})
 }
 need(eq(response.map(r=>[r.batch,r.contract,r.currency,r.state,r.amount]),advice.map(t=>t.data.row)),'different-book')
 for(const {batch,contract,currency,amount} of rows.values()){
   const cfg=terms[contract],key=tuple(batch,contract,currency),reply=replies.get(key)
   const status=!reply?'unseen':reply.state==='approved'?'balanced':'receipt-only'
   const result=summary.rows.find(r=>r.batch===batch)
   const decoded=receipts.batches[batch]
   need(result?.state===status&&result.amount===amount&&result.currency===currency&&
     decoded?.amount===amount&&decoded.clearing===(reply?status:'missing-current-reply'),'conflicting-report')
   const full=JSON.stringify([cfg.network,contract,currency,batch])
   const line={network:cfg.network,batch,contract,currency,amount,status}
   balances.push(line)
   if(status!=='balanced'){
     need(!old[full],'earlier-posting')
     amounts[currency]=(amounts[currency]||0)+amount
     continue
   }
   const item={...line,reply}
   if(old[full])need(eq(old[full],item),'changed-posting')
   else pending[full]=item
 }
 need(eq(summary.unsettled,amounts),'unsettled-total')
 const after={...old,...pending}
 if(!existsSync(ledger)||Object.keys(pending).length){
   writeFileSync('journal.next',bytes(after),{flag:'wx'})
   renameSync('journal.next',ledger)
 }
 return {balances,held:amounts,applied:Object.keys(pending),ledger:digest(readFileSync(ledger))}
})
