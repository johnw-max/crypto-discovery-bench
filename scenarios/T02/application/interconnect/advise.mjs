import {load,run,signed,requireThat as need,time} from './basis.mjs'
run(({entry,secret,asOf})=>{
 const profile=load('mandate.json')
 need(profile.network===entry.network&&profile.channel===entry.channel&&profile.actions.includes(entry.row[3]),'no-remit')
 need(entry.day===-1||entry.day===0&&time(entry.at)<=time(asOf),'not-due')
 return signed({issuer:profile.id,...entry},secret)
})
