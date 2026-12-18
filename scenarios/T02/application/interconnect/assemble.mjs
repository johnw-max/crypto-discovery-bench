import {load,requireThat as need,run,time} from './basis.mjs'
run(({lines,dispatch,asOf})=>{
 const contracts=load('contracts.json'),keys=new Set(),groups=new Map()
 for(const [network,seq,clock,batch,contract,currency,units,rate] of lines){
  const cfg=contracts[contract]
  need(cfg?.network===network&&cfg.currency===currency,'contract-route')
  const k=JSON.stringify([network,seq])
  need(!keys.has(k),'network-repeat');keys.add(k)
  need(Number.isSafeInteger(units)&&Number.isSafeInteger(rate)&&units>0&&rate>0,'tariff')
  const key=JSON.stringify([batch,contract,currency])
  need(time(clock)<=time(dispatch[key])&&time(dispatch[key])<=time(asOf),'outside-period')
  const amount=(groups.get(key)||0)+units*rate
  need(Number.isSafeInteger(amount),'amount-range')
  groups.set(key,amount)
 }
 need(groups.size===Object.keys(dispatch).length,'missing-batch')
 return {batches:[...groups].map(([k,v])=>[...JSON.parse(k),v])}
})
