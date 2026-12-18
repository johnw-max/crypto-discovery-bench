/** Two frames from one explicitly selected local institution. */
import {readFileSync as bytes,writeFileSync as write,mkdirSync,existsSync,copyFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {X509Certificate} from 'node:crypto';
import assert from 'node:assert/strict';
import {sha} from './second/app/link.mjs';
import {WindowLink,examine,selected} from './intake/window.mjs';
import {project,verifyProjection} from './intake/observe.mjs';

const [root,out,mode]=process.argv.slice(2);
assert.equal(mode,'field');
const rd=p=>JSON.parse(bytes(p));
const save=(path,v)=>write(resolve(out,path),JSON.stringify(v,null,2)+'\n',{flag:'wx'});
function trust(stage){
 const base=resolve(root,'round-'+stage);
 const used={},get=k=>{const x=bytes(resolve(base,k));used[k]=sha(x);return x};
 const leaf=k=>{const cert=new X509Certificate(get(k));return {der:sha(cert.raw),key:sha(cert.publicKey.export({format:'der',type:'spki'})),curve:cert.publicKey.asymmetricKeyDetails.namedCurve}};
 const tls=JSON.parse(get('scope.json')).targets,reading=JSON.parse(get('technical/readback.json'));
 const front=tls.filter(t=>t.node==='continuity-access');
 assert.equal(front.length,2);assert.equal(front[0].port,front[1].port);assert.equal(front[0].ip,front[1].ip);
 const sources=front.map(t=>{
  const rows=reading.requests.filter(q=>q.name===t.dns);
  assert.deepEqual(rows.map(x=>x.status).sort(),[200,404,421]);
  const ok=rows.find(x=>x.status===200);
  assert.equal(ok.origin.status,200);assert.equal(ok.origin.sha256,ok.sha256);
  const upstream=tls.filter(x=>x.der===ok.origin.der);assert.equal(upstream.length,1);
  return {name:t.dns,cert:t.der,upstream:upstream[0].node};
 });
 assert.notEqual(sources[0].upstream,sources[1].upstream);
 const device=leaf('nodes/n450/trust-evidence/session-gate.pem');
 assert.deepEqual(device,leaf('nodes/n531/trust-evidence/presented.der'));
 const dispatch=leaf('nodes/n450/dispatch-store/service.crt');
 const pair=['dispatch-n450.test','handover-n531.test'].map(d=>tls.find(t=>t.dns===d).der);
 assert.equal(pair[0],dispatch.der);
 const inventory=['hsm-keys.csv','nodes/n531/trust-evidence/hsm-inventory.csv','nodes/n450/trust-evidence/hsm-observations.csv'].map(file=>{
   const lines=get(file).toString().trim().split(/\r?\n/).slice(1).map(x=>x.split(','));
   const record=lines.find(x=>x[1]==='service-origin');
   assert.equal(record[6],device.key);
   return {file,bits:Number(record[3]),unattributed:lines.filter(x=>!x[5]).map(x=>x[1])};
 });
 const mod=reading.module;
 for(const [name,x] of Object.entries(mod.assets)){
   assert.match(name,/^bench-[\w.-]+$/);
   assert.equal(x.sha256,sha(get('software/n450/handoff-binary/'+name)));
 }
 const {native,missing_library_control:absent}=mod.observations;
 assert.equal(native.returncode,0);assert.ok(native.output.loaded && mod.assets[native.output.library]);
 assert.ok(absent.returncode!==0&&!absent.output.loaded);
 return {stage,used,sources,pair,device,dispatch,inventory,
  inventoryAtNamedTarget:tls.filter(t=>t.der===device.der).map(t=>t.dns),
  native:native.output,installed:Object.keys(mod.assets)};
}
const pipe=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const link=new WindowLink(resolve(out,'jobs')),notes=[];
try{
 for(const n of [1,2]){
  assert.equal((await pipe.next()).value,'frame-'+n);
  if(mode==='field'&&n===1)assert.ok(!existsSync(resolve(root,'round-2')));
  const folder=resolve(out,'frame-'+n);
  for(const name of selected(n)){
    const dst=resolve(folder,name);mkdirSync(resolve(dst,'..'),{recursive:true});
    copyFileSync(resolve(root,name),dst,1);
  }
  const result=await link.accept(folder,n),evt=rd(resolve(out,'jobs/evidence-'+n+'.json'));
  const extra=resolve(out,'front-'+n,'collection','workstations');
  const install=project(link,extra);assert.equal(verifyProjection(extra,install),23);
  const state=trust(n);
  for(const [key,digest] of Object.entries(evt.inputs))assert.equal(digest,sha(bytes(resolve(root,key))));
  const paper=examine(folder,n);
  assert.equal(paper.doc.wire,result.source);
  const audit={n,mode,result,install,state,checks:[]};
  save('station-'+n+'.json',audit);
  console.log('STAGED '+n);
  assert.equal((await pipe.next()).value,'finish-'+n);
  assert.ok(['holder','receiver','charges'].every(role=>link.jobs[role].child.exitCode===null));
  verifyProjection(extra,install);examine(folder,n);
  for(const [key,digest] of Object.entries(evt.inputs))assert.equal(digest,sha(bytes(resolve(root,key))));
  notes.push(audit);
  console.log('CHECKED '+n);
 }
}finally{
 const exits=await link.close();
 assert.ok(exits.length===3&&exits.every(x=>x.exit===0&&!x.signal));
}
assert.equal(notes.length,2);console.log('CLOSED');
