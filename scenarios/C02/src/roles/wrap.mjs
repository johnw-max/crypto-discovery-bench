import {need,equal,load,scope,encode,digest,native,seal,persist} from '../protocol.mjs';
export function processMessage(msg,{session,keys,sign}){
 const change=native(msg.delivery,1,keys.publisher);
 const old=load('active-object.json');
 need(equal(scope(old),change.previous),'source-pointer');
 const data=encode({...change.staged,body:old.body});
 need(typeof old.body==='string'&&old.body.length>0,'empty-object');
 const aad={session,target:change.staged,changeRef:change.changeRef,recipient:'reader'};
 const box=encode(seal(data,aad,keys.readKey));
 persist('staged.bin',box);
 return sign({purpose:'staged-object',stage:1,change,content:digest(data),artifact:digest(box)})
}
