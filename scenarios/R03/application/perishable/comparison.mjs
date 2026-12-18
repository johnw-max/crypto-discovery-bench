import {run,need,seal} from './basis.mjs'
run(({trial,secret})=>{
 need(trial.action==='compare'&&trial.ref,'no-comparison')
 const pair=trial.ref.split('-')
 need(pair.length===2&&pair[0]!==pair[1],'same-zone')
 return seal(secret,{operation:'comparison',day:trial.day,order:trial.order,pair})
})
