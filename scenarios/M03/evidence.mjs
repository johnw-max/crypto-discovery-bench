import {createHash,generateKeyPairSync,createPublicKey,sign,constants,verify,X509Certificate} from 'node:crypto';
import {deepStrictEqual as eq,ok} from 'node:assert/strict';
import {join} from 'node:path';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
export const sha=b=>createHash('sha256').update(b).digest('hex');
export const fp=p=>sha(readFileSync(p));
export const read=p=>JSON.parse(readFileSync(p));
export const put=(p,x)=>writeFileSync(p,JSON.stringify(x,null,2)+'\n',{flag:'wx'});
const publicPem=k=>k.publicKey.export({format:'pem',type:'spki'});
const fingerprint=k=>sha(createPublicKey(k).export({format:'der',type:'spki'}));
export function pair(label){
 if(['K-A2','K-B2'].includes(label))return generateKeyPairSync('ml-dsa-65');
 if(label==='K-A1')return generateKeyPairSync('rsa',{modulusLength:2048});
 return generateKeyPairSync('ec',{namedCurve:'prime256v1'});
}
export function issue(label,k,raw){
 const key=publicPem(k);
 const signature=sign(['K-A2','K-B2'].includes(label)?null:'sha256',raw,label==='K-A1'?{key:k.privateKey,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}:k.privateKey);
 return {label,key,body:raw.toString('base64'),signature:signature.toString('base64')};
}
function csv(p){
 const [header,...rows]=readFileSync(p,'utf8').replace(/^\uFEFF/,'').trimEnd().split(/\r?\n/);
 const fields=header.split(',');
 return rows.map(row=>{const v=row.split(',');eq(v.length,fields.length);return Object.fromEntries(fields.map((k,i)=>[k,v[i]]))});
}
export function load(root){
 const base=join(import.meta.dirname,'basis.json');
 for(const [p,h] of Object.entries(read(base)))eq(fp(join(root,p)),h,p);
 const site=join(root,'estate/classic/cases/M03'),unit=join(root,'institutions/M03');
 const reports=csv(join(site,'reports.csv')),stamps=csv(join(site,'stamps.csv')),deliveries=csv(join(site,'dispatch.csv'));
 const policy=read(join(site,'policy.json')),config=read(join(site,'config/quality-policy.json'));
 const recovery=csv(join(site,'recovery.csv')),layout=csv(join(site,'file-layout.csv'));
 const graph=read(join(unit,'services/graph.json')).nodes;
 const flow=read(join(unit,'flow.json'));
 const windows=flow.steps.map(({at,input,context})=>{
   const window={reports:reports.filter(r=>r.started<=at),stamps:stamps.filter(r=>r.at<=at),deliveries:deliveries.filter(r=>r.at<=at)};
   eq(window.reports,input.reports);eq(window.stamps,context.stamps);eq(window.deliveries,context.deliveries);eq(policy.time_authority,context.authority);
   return {at,...window};
 });
 return {windows,reports,stamps,recovery,policy,config,layout,graph,basis:fp(base)};
}
export function detached(b,native){
 const seen=new Map(),pins={};
 function get(seq,label,row){
   if(seen.has(seq)){const pinned=seen.get(seq);eq(pinned.label,label);return pinned;}
   const type=seq<=b.reports.length?'report':seq===b.reports.length+1?'old':'stamp';
   const canonical=type==='report'?JSON.stringify(row):type==='old'?'exercise legacy D191':Object.values(row).join('|');
   let proof;
   {
     const dir=join(native,'operations/detached',String(seq)),store=read(join(native,'operations/crypto.json'));
     const meta=store.signatures[seq-1],raw=readFileSync(join(dir,'message.bin')),sig=readFileSync(join(dir,'signature.bin'));
     const key=readFileSync(join(dir,'public.pem'),'ascii');
     eq([meta.label,meta.message_sha256,meta.signature_sha256],[label,sha(raw),sha(sig)]);
     eq(fingerprint(key),store.keys[label].public_key_sha256);
     if(type==='report'){eq(JSON.parse(raw),row);eq(sha(raw),fp(join(native,'operations/reports',row.batch+'.json')))}
     else eq(raw.toString(),canonical);
     proof={label,key,body:raw.toString('base64'),signature:sig.toString('base64')};
   }
   const pin=fingerprint(proof.key);if(pins[label])eq(pins[label],pin);
   pins[label]=pin;seen.set(seq,proof);return proof;
 }
 return {pins,
   report:r=>get(b.reports.findIndex(s=>JSON.stringify(s)===JSON.stringify(r))+1,r.signer,r),
   old:()=>get(b.reports.length+1,'K-A1',null),
   stamp:r=>get(b.reports.length+2+b.stamps.filter(s=>s.state==='registered').findIndex(s=>JSON.stringify(s)===JSON.stringify(r)),r.authority,r)};
}
export function binding(b,native,n){
 const window=b.windows[n-1];
 const dir=join(native,'round-'+n),files={};
 const raw=p=>{const buf=readFileSync(join(dir,p));files[p]=sha(buf);return buf};
 const get=p=>JSON.parse(raw(p));
 const exchange=get('exchange/trace.json'),msg=raw('exchange/document.json'),sent=raw('exchange/outbox.json');
 const spk=raw('exchange/sender.pem');
 ok(verify(null,msg,spk,raw('exchange/detached.sig')));
 eq(sha(spk),fp(join(native,'repos/n858/signer.pem')));
 eq(raw('exchange/inbox.json'),sent);eq(Buffer.from(JSON.parse(sent).message,'base64'),msg);
 eq([exchange.stage,exchange.at,exchange.transport,exchange.received.delivery.sha256,exchange.received.signature_verified],
    [n,window.at,'file',sha(sent),true]);
 const decoded=JSON.parse(msg);
 eq([decoded.name,decoded.stage],['n858',n]);
 const expected=window.reports.map(r=>{const entry=[r.batch,r.digest,r.version,r.scope,r.signer,r.process,r.started];
   return {entry,address:createHash('sha384').update(JSON.stringify(entry)).digest('hex')}});
 eq(decoded.document.runs,expected);
 const op=raw('technical/operation.json'),meta=JSON.parse(op);
 ok(verify('sha256',op,raw('technical/receipt.pem'),raw('technical/operation.sig')));
 eq([meta.office,meta.stage,meta.document,meta.signed_mail],['n412',n,sha(msg),sha(sent)]);
 const service=get('technical/services.json'),scope=get('scope.json'),trace=get('technical/trace.json');
 eq(trace.delivery,'file');
 const index=raw('technical/index.json'),jobs=trace.result.invocations;
 eq(jobs.map(j=>j.name),[(process.platform==='linux'?'reports.elf':'reports.exe'),(process.platform==='linux'?'journal.elf':'journal.exe')]);
 for(const j of jobs)eq([j.parent,j.exit,j.image],[scope.hosts.n412.pid,0,sha(raw('software/n412/bin/'+j.name))]);
 eq([jobs[0].input_sha256,jobs[0].output_sha256,jobs[1].input_sha256],[sha(msg),sha(index),sha(index)]);
 for(const key of ['index.json','trace.json','services.json'])eq(files['technical/'+key],meta.parts[key]);
 const registry=read(join(native,'role-identities.json'));
 eq(service.registration,fp(join(native,'role-identities.json')));
 const result={},seen={};
 for(const [i,node] of b.graph.entries()){
   const id=node.id,name='transactions/'+id,key=raw('nodes/svc-'+id+'/unit/signer.pem');
   const envelope=get(name+'.json'),input=raw(name+'.input.json'),payload=Buffer.from(envelope.payload,'base64');
   eq(sha(key),registry.signers[id]);ok(verify(null,payload,key,Buffer.from(envelope.signature,'base64')));
   const m=JSON.parse(payload),worker=service.workers[i];
   eq([m.id,m.stage,m.inputSHA256,m.parents],[id,n,sha(input),Object.fromEntries(node.parents.map(p=>[p,seen[p]]))]);
   eq([worker.pid,worker.hash,worker.transfer],[scope.hosts['svc-'+id].pid,sha(payload),files[name+'.json']]);
   if(node.inputs.includes('document'))eq(JSON.parse(input).document,decoded.document);
   if(node.inputs.includes('context'))eq(JSON.parse(input).context,{stamps:window.stamps,deliveries:window.deliveries,authority:b.policy.time_authority});
   result[id]=m.result;seen[id]=sha(payload);
 }
 const rows=result['offline-dispatch'],answer=get('exchange/result.json');
 eq(answer.production,rows.rows.map(r=>({batch:r.batch,timestamp:r.timestamp,entry:r.dispatch,customer:r.customer})));
 const observed={};
 for(const item of b.layout.filter(x=>+x.round===n)){
   const label=item.label;
   const cert=new X509Certificate(raw('nodes/'+item.node+'/file-'+label+'/'+label+'.crt'));
   const material=read(join(native,'operations/crypto.json')).keys[label];
   eq(sha(cert.raw),material.cert_sha256);
   observed[item.node+'/'+label]=sha(cert.publicKey.export({type:'spki',format:'der'}));
   eq(observed[item.node+'/'+label],material.public_key_sha256);
 }
 if(n===1)eq(get('nodes/n412/file-quality-policy/quality-policy.json'),b.config);
 const witness=service.workers[b.graph.findIndex(x=>x.id==='time-join')].readback;
 const disk=existsSync(join(dir,'nodes/svc-time-join/unit/service.crt'));
 const targets=scope.targets.filter(t=>t.node==='svc-time-join');
 return {anchor:sha(op),mode:'native file',window:{at:exchange.at,reports:decoded.document.runs.map(({entry})=>{const [batch,digest,version,scope,signer,process,started]=entry;return {source:'b04',started,batch,digest,version,scope,signer,process}}),
   stamps:result['time-register'].marks,deliveries:result['dispatch-ledger'].events},rows,files,observed,
   index:trace.credentials.index,jobs,disk,witness,targets};
}
