/** Local-only bridge for at-window records. Receives two paths in order.
 * No implicit discovery, clock advancement, completion or product actions.
 */
import {X509Certificate,createPublicKey,verify} from 'node:crypto';
import {existsSync,readFileSync as read,readdirSync,writeFileSync as write,mkdirSync} from 'node:fs';
import {resolve,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {authenticated,station,loadFrame} from '../second/dispatch.mjs';
import {sha,requireValue} from '../second/app/link.mjs';
import {assess} from '../reconciliation/decision.mjs';
const home=fileURLToPath(new URL('.',import.meta.url));
const settings=JSON.parse(read(resolve(home,'config.json')));
const shared=['role-identities.json','repos/n450/signer.pem'];
const per=['exchange/inbox.json','exchange/trace.json','technical/index.json','technical/operation.json',
 'technical/operation.sig','technical/receipt.pem','technical/trace.json','technical/journal.out',
 'technical/services.json','software/n531/bin/session.exe','software/n531/bin/journal.exe',
 ...['root','issuer','service'].map(x=>'nodes/n531/signing-store/'+x+'.crt'),
 ...['receiver-state','path-tests','charge-archive'].flatMap(x=>['transactions/'+x+'.json','nodes/svc-'+x+'/unit/signer.pem'])];
export function selected(n){
 requireValue([1,2].includes(n),'stage');return [...shared,...per.map(k=>'round-'+n+'/'+k)].sort();
}
export function examine(dir,n){
 const files=readdirSync(dir,{recursive:true,withFileTypes:true});
 requireValue(!files.some(f=>f.isSymbolicLink()),'links');
 const list=files.filter(x=>x.isFile()).map(x=>relative(dir,resolve(x.parentPath,x.name)).replaceAll('\\','/')).sort();
 requireValue(JSON.stringify(list)===JSON.stringify(selected(n)),'scope');
 const bytes=Object.fromEntries(list.map(x=>[x,sha(read(resolve(dir,x)))]));
 const rd=resolve(dir,'round-'+n),get=x=>read(resolve(rd,x));
 const registry=read(resolve(dir,'role-identities.json'));
 const keys=JSON.parse(registry).signers;
 const [ca,mid,leaf]=['root','issuer','service'].map(x=>new X509Certificate(get('nodes/n531/signing-store/'+x+'.crt')));
 const issuer=read(resolve(dir,'repos/n450/signer.pem'));
 const frame=loadFrame(rd);
 requireValue(ca.ca&&mid.ca&&ca.verify(ca.publicKey)&&mid.verify(ca.publicKey)&&leaf.verify(mid.publicKey),'enrolled-chain');
 requireValue(leaf.publicKey.equals(createPublicKey(frame.receiptKey)),'enrolled-signer');
 const meter=get('nodes/svc-charge-archive/unit/signer.pem');
 const pins={origin:sha(issuer),operations:sha(frame.receiptKey),meter:keys['charge-archive'],
  register:sha(registry),authority:sha(ca.raw)};
 const {doc,input,source}=authenticated(frame,n,issuer,pins);
 const op=JSON.parse(frame.operation),log=JSON.parse(frame.services);
 requireValue(op.parts['services.json']===sha(frame.services)&&log.registration===pins.register,'services');
 const trace=JSON.parse(get('exchange/trace.json'));
 requireValue(trace.stage===n&&trace.received.delivery.sha256===doc.wire &&
   trace.published.payload===doc.wire&&trace.sender==='n450'&&trace.receiver==='n531','window');
 function evidence(name){
  const k=get('nodes/svc-'+name+'/unit/signer.pem'),body=get('transactions/'+name+'.json');
  const env=JSON.parse(body),content=Buffer.from(env.payload,'base64');
  requireValue(sha(k)===keys[name]&&verify(null,content,k,Buffer.from(env.signature,'base64')),'signer');
  const event=JSON.parse(content);
  requireValue(event.id===name&&event.stage===n&&log.workers.some(record=>record.id===name&&record.stage===n&&
    record.hash===sha(content)&&record.transfer===sha(body)),'signed-activity');
  return event.result;
 }
 return {trust:{operations:frame.receiptKey,meter,pins},issuer,doc,input,source,bytes,
   responses:[trace.early?.status??null,trace.received.delivery.status],
   receiver:evidence('receiver-state'),probe:evidence('path-tests'),charges:evidence('charge-archive')};
}
export class WindowLink{
 constructor(directory){
   this.out=directory;this.n=0;this.closed=false;
   requireValue(!existsSync(directory),'output exists');
   mkdirSync(directory);
 }
 async accept(folder,n){
   requireValue(!this.closed && this.n+1===n,'order');
   const f=examine(folder,n);
   if(!this.jobs){
     this.pins=f.trust.pins;
     this.jobs=await station(this.out,settings,f.issuer,f.trust);
   }
   requireValue(JSON.stringify(f.trust.pins)===JSON.stringify(this.pins),'registration change needs review');
   const {receiver,holder,charges}=this.jobs;
   const rq=await receiver.send(f.input),q=receiver.check(rq,f.doc);
   const rp=await holder.send({...f.input,ticket:rq}),p=holder.check(rp,f.doc);
   const rb=await charges.send({...f.input,ticket:rp,source:f.source}),b=charges.check(rb,f.doc);
   const decision=assess(f.doc.offer,q,p,b,f.receiver,f.probe.probes,f.charges.signoffs);
   const record={n,pins:this.pins,inputs:f.bytes,responses:f.responses,
    source:f.doc.wire,observed:{q,p,b},tickets:{rq,rp,rb},decision};
   const save=resolve(this.out,'evidence-'+n+'.json');
   write(save,JSON.stringify(record,null,2)+'\n',{flag:'wx'});
   this.n=n;
   return {n,receipt:sha(read(save)),source:record.source,decision};
 }
 async close(){
   requireValue(!this.closed,'closed');this.closed=true;
   const exits=this.jobs?await this.jobs.stop():[];
   write(resolve(this.out,'closed.json'),JSON.stringify({windows:this.n,exits},null,2)+'\n',{flag:'wx'});
   requireValue(exits.every(x=>x.exit===0&&!x.signal),'worker stop');
   return exits;
 }
}
