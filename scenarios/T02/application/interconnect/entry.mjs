import {load,run,valid,time,requireThat as need} from './basis.mjs'
run(({frame})=>{
 const p=load('admission.json')
 const d=valid(frame,p.cert,p.alg)
 need(d.channel===p.channel&&d.network===p.network,'different-channel')
 const t=time(d.at)
 const changed=t>=time(p.from)&&t<time(p.until)&&(!p.restore||t<time(p.restore))
 need(d.edition===(changed?p.window:p.ordinary),'outside-license')
 return {channel:p.channel,network:p.network,edition:d.edition,ref:d.ref,at:d.at}
})
