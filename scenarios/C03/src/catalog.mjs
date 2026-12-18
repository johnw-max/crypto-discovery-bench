import {readFileSync} from 'node:fs';
import {verify} from 'node:crypto';
import {need,ref,digest,publicSet} from './record.mjs';
export function respond({round},ctx){
 const dir='r'+round;
 const packet=readFileSync(dir+'/document.json');
 need(verify(null,packet,readFileSync('signer.pem'),readFileSync(dir+'/detached.sig')),'unverified-mail');
 const {name,stage,document}=JSON.parse(packet);
 need(name==='n901'&&stage===round,'out-of-window');
 const entries=publicSet(dir);
 const {published,assertions}=document;
 need(entries.length===new Set(published).size&&published.every(k=>entries.filter(c=>c.label===k).length===1),'catalog-incomplete');
 for(const event of assertions)need(ref([event.audience,event.assertion,event.identity])===event.reference&&published.includes(event.identity),'wrong-publication');
 return ctx.sign({round,document:digest(packet),published,entries,rows:assertions})
}
