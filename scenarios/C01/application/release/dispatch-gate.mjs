import {payload,send,read} from './basis.mjs'
const responses=payload()
const required=read('recovery.json').sites.map(x=>x.station)
const missing=required.filter(x=>!responses[x]?.recorded||responses[x].inventory?.station!==x)
send({missing,readyForFurtherReview:missing.length===0})
