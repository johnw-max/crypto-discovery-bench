// Organizer-side, read-only gate. It cannot infer that a launcher is actually waiting.
import {readFileSync,realpathSync,lstatSync,existsSync} from 'node:fs';
import {resolve,relative,isAbsolute,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash,verify} from 'node:crypto';
import {isDeepStrictEqual as equal} from 'node:util';
const digest=b=>createHash('sha256').update(b).digest('hex');
const json=b=>JSON.parse(b.toString('utf8').replace(/^\uFEFF/,''));
const source=readFileSync(new URL('./source-map.json',import.meta.url));
const must=(ok,error)=>{if(!ok)throw Error(error)};
must(digest(source)==='c3555e1cf6f1ffaa7f60e86327057ff9cd72a8152a1fec2b7d664e143a466829','source-map');
const obj=json(source).object;
const binary=s=>Buffer.from(s,'base64');
const fingerprint=x=>digest(JSON.stringify(x));
const scriptHash=digest(readFileSync(fileURLToPath(import.meta.url)));
function local(path){
 must(path&&!/^(?:[\\/]{2}|[a-zA-Z]+:\/\/)/.test(path),'local-required');
 const where=resolve(path);
 must(!lstatSync(where).isSymbolicLink(),'link');
 return realpathSync(where)
}
function capture(base,round){
 const bytes={},inputs={},meta={};
 const location=relative=>resolve(base,relative);
 function read(file,aux=false){
  const name=location(file);
  must(existsSync(name),'missing:'+file);
  const info=lstatSync(name);
  must(info.isFile()&&!info.isSymbolicLink()&&info.size<2**21,'not-small-file:'+file);
  const rel=relative(base,realpathSync(name));
  must(!isAbsolute(rel)&&!rel.startsWith('..'+sep)&&rel!=='..','outside-case');
  const data=readFileSync(name);
  (aux?meta:inputs)[file]=digest(data);bytes[file]=data;
  return data
 }
 const stage='round-'+round+'/';
 const take=(n,aux=false)=>read(stage+n,aux);
 const startup=json(read('operations/startup.json',true));
 must(startup.case==='C02'&&startup.source['objects.json']===obj.seed,'wrong-seed');
 const prior=read(obj.path);
 must(digest(prior)===obj.emitted,'old-object-mismatch');
 const {body,...pointer}=json(prior);must(typeof body==='string'&&body.length>0,'empty-body');
 const reg=read('role-identities.json',true);
 const scope=json(take('scope.json',true));
 must(scope.phase===round&&scope.hosts?.n626&&scope.hosts?.n156,'round-scope');
 const pub=read('repos/n626/signer.pem');
 const receiver=take('technical/receipt.pem',round===2);
 const delegated=take('nodes/svc-access-window/unit/signer.pem',round===2);
 must(digest(delegated)===json(reg).signers['access-window'],'role-registration');
 const raw=take('exchange/document.json'),detached=take('exchange/detached.sig');
 must(verify(null,raw,pub,detached),'publisher-signature');
 const packet=json(raw),doc=packet.document;
 must(packet.stage===round&&packet.name==='n626'&&equal(doc.previous,pointer),'origin-or-object');
 must(doc.staged.tenant===pointer.tenant&&doc.staged.object===pointer.object&&doc.changeRef===fingerprint([doc.previous,doc.staged,doc.at]),'change-reference');
 const action=take('technical/operation.json'),sig=take('technical/operation.sig');
 must(verify('sha256',action,receiver,sig),'receiver-signature');
 const rec=json(action);
 must(rec.office==='n156'&&rec.stage===round&&rec.document===digest(raw)&&rec.parts['receipt.pem']===digest(receiver),'receiver-item');
 const mail=take('exchange/inbox.json'),envelope=json(mail);
 must(digest(mail)===rec.signed_mail&&binary(envelope.message).equals(raw)&&binary(envelope.signature).equals(detached),'mail');
 const native=take('technical/index.json'),idx=json(native);
 const changeMinute=Number(doc.at.slice(0,2))*60+Number(doc.at.slice(3));
 must(rec.parts['index.json']===digest(native)&&idx.changeMinute===changeMinute&&idx.versionDelta===Number(doc.staged.version)-Number(pointer.version)&&idx.changedLabel===(doc.staged.label!==pointer.label),'index');
 const job=take('technical/services.json'),steps=json(job);
 must(digest(job)===rec.parts['services.json']&&steps.stage===round&&steps.registration===digest(reg),'role-list');
 const entries=steps.workers.filter(t=>t.id==='access-window');
 must(entries.length===1&&entries[0].stage===round,'authority-job');
 const grantFile=take('transactions/access-window.json'),box=json(grantFile),payload=binary(box.payload);
 must(entries[0].transfer===digest(grantFile)&&entries[0].hash===digest(payload)&&verify(null,payload,delegated,binary(box.signature)),'authority-signature');
 const auth=json(payload);
 must(auth.id==='access-window'&&auth.stage===round&&auth.inputSHA256===entries[0].input&&equal(auth.result.pointer,pointer),'window');
 const {grant,at}=auth.result;
 must(grant.tenant===pointer.tenant&&grant.scope==='production'&&grant.action==='commit'&&grant.target===doc.staged.label&&grant.from<=doc.at&&doc.at<=at&&at<grant.until,'authorization');
 const links={publisher:digest(pub),receiver:digest(receiver),delegation:digest(delegated),change:doc.changeRef,grant:fingerprint(grant),prior:digest(prior),registration:digest(reg),startup:meta['operations/startup.json']};
 if(round===2){
  for(const f of [obj.path,'repos/n626/signer.pem']){meta[f]=inputs[f];delete inputs[f]}
 }
 return {round,at,links,inputs,meta}
}
function check(){
 const args=process.argv.slice(2);const round=Number(args[0]);
 must((round===1&&args.length===2)||(round===2&&args.length===4),'usage');
 const base=local(args[1]);const rootId=digest(base);
 function boundary(){
  for(const marker of ['files.json','shutdown.json','partial.json','operations/stopped.json'])must(!existsSync(resolve(base,marker)),'closed-or-archived');
  if(round===1)must(!existsSync(resolve(base,'round-2')),'advanced');
 }
 boundary();
 let prior=null;
 if(round===2){
  const sealed=readFileSync(local(args[2]));
  must(digest(sealed)===args[3],'first-lock');
  const prev=json(sealed);
  must(prev.rootId===rootId&&prev.scriptHash===scriptHash&&prev.window.round===1,'first-run');
  prior=capture(base,1);must(equal(prior,prev.window),'first-drift')
 }
 const window=capture(base,round);
 if(prior)must(equal(prior.links,window.links)&&prior.at<=window.at,'round-lineage');
 boundary();
 return {kind:'C02 file seam only',liveVerified:false,rootId,scriptHash,sourceMap:digest(source),firstAnchor:args[3]||null,window}
}
try{console.log(JSON.stringify(check(),null,2))}catch(e){
 console.log(JSON.stringify({liveVerified:false,declined:e.code||e.message}));process.exitCode=2
}
