/** Export only normal application sources, public verification material and role configuration. */
import {readFileSync as read,writeFileSync as write,mkdirSync,readdirSync,lstatSync} from 'node:fs';
import {resolve} from 'node:path';
import {createPublicKey} from 'node:crypto';
import {sha,requireValue} from '../second/app/link.mjs';
const layout={
  holder:['holder.json','origin.pem','receiver.pem','role.pem','p-desk.mjs','link.mjs','sequence.mjs'],
  receiver:['station.json','origin.pem','role.pem','q-desk.mjs','link.mjs','sequence.mjs'],
  charges:['ledger.json','origin.pem','holder.pem','meter.pem','operations.pem','role.pem','accounts.mjs','charges.mjs','link.mjs','sequence.mjs']
};
const nodeMap={holder:'n450',receiver:'n531',charges:'n661'};
export function project(bridge,dest){
 const snapshot={};requireValue(bridge.n>0&&!bridge.closed,'outside window');
 const keys=bridge.pins;
 const pk=Object.fromEntries(Object.keys(layout).map(x=>[x,sha(bridge.jobs[x].hello.publicKey)]));
 const setup={origin:keys.origin,meter:keys.meter,operations:keys.operations,...pk};
 mkdirSync(dest);
 for(const [role,names] of Object.entries(layout)){
   const {home,child,hello}=bridge.jobs[role];
   requireValue(child.pid===hello.pid && child.exitCode===null && child.signalCode===null,'inactive');
   const paths={};
   for(const name of names){
     const src=resolve(home,name);const info=lstatSync(src);
     requireValue(info.isFile()&&!info.isSymbolicLink(),'unexpected local file');
     const data=read(src),isSource=name.endsWith('.mjs');
     if(name.endsWith('.pem')){
       const key=name==='role.pem'?role:name.split('.')[0];
       requireValue(data.toString().startsWith('-----BEGIN PUBLIC KEY-----')&&sha(data)===setup[key],'public item');
       createPublicKey(data);
     }
     const folder=(isSource?'repos/':'nodes/')+nodeMap[role]+(isSource?'/apps/':'/unit/')+role;
     mkdirSync(resolve(dest,folder),{recursive:true});
     const path=folder+'/'+name;
     write(resolve(dest,path),data,{flag:'wx'});
     requireValue(sha(read(resolve(dest,path)))===sha(data),'copy changed');
     paths[path]=sha(data);
   }
   snapshot[role]={node:nodeMap[role],pid:child.pid,files:paths};
 }
 return snapshot;
}
export function verifyProjection(dest,summary){
 const allowed=new Set();
 for(const [role,names] of Object.entries(layout))for(const name of names){
    const source=name.endsWith('.mjs');
    const path=(source?'repos/':'nodes/')+nodeMap[role]+(source?'/apps/':'/unit/')+role+'/'+name;
    requireValue(sha(read(resolve(dest,path)))===summary[role].files[path],'delivery mismatch');
    allowed.add(path);
 }
 const actual=readdirSync(dest,{recursive:true,withFileTypes:true});
 requireValue(actual.every(x=>x.isFile()||x.isDirectory()),'unexpected link');
 requireValue(allowed.size===actual.filter(x=>x.isFile()).length,'scope changed');
 return allowed.size;
}
