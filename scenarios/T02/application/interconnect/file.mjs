import {load,requireThat as need,signed,run} from './basis.mjs'
run(({record,secret})=>{
 const [batch,contract,currency,amount]=record
 const terms=load('contracts.json')[contract]
 need(terms?.inspection==='signed'&&terms.currency===currency,'outside-file-authority')
 return signed({operation:'billing-file',network:terms.network,batch,contract,currency,amount},secret,'PSS')
})
