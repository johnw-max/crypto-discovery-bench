// Read-only custodian check. Emit only current-window paths and hashes.
import {resolve} from 'node:path';
import {readFileSync,existsSync,realpathSync,lstatSync} from 'node:fs';
import {verify,createHash} from 'node:crypto';
import {strict as a} from 'node:assert';
import {fileURLToPath} from 'node:url';
const H=(b,alg='sha256')=>createHash(alg).update(b).digest('hex');
const parse=b=>JSON.parse(b.toString('utf8'));
const digest=x=>H(JSON.stringify(x));
const config=parse(readFileSync(new URL('./source-map.json',import.meta.url)));
const [param,folder,file,anchor]=process.argv.slice(2),root=realpathSync(folder),round=Number(param),rootId=H(root);
function boundary(){
 for(const f of ['files.json','shutdown.json','partial.json','operations/stopped.json'])a(!existsSync(resolve(root,f)),'closed');
 if(round===1)a(!existsSync(resolve(root,'round-2')),'advanced')
}
function capture(r){
 const prefix='round-'+r+'/',inputs={},meta={};
 function get(p,feed=false){
  const name=resolve(root,p);a(!lstatSync(name).isSymbolicLink()&&realpathSync(name)===name,'nonlocal');
  const raw=readFileSync(name);
  (feed?inputs:meta)[p]=H(raw);return raw
 }
 const take=(p,feed=false)=>get(prefix+p,feed);
 const setup=parse(get('operations/startup.json'));
 a(setup.case==='P01'&&setup.source['layout.json']===config.layout,'source');
 const scope=parse(take('scope.json'));a(scope.phase===r&&scope.hosts.n320&&scope.hosts.n782,'scope');
 const issuer=get('repos/n320/signer.pem',true);
 const delivery=take('exchange/document.json',true),detached=take('exchange/detached.sig',true);
 a(verify(null,delivery,issuer,detached),'issuer');
 const publication=parse(delivery);a(publication.name==='n320'&&publication.stage===r,'wrong-window');
 const sent=take('exchange/inbox.json'),box=parse(sent);
 a(Buffer.from(box.message,'base64').equals(delivery)&&Buffer.from(box.signature,'base64').equals(detached),'inbox');
 const seal=take('technical/operation.json'),receiver=take('technical/receipt.pem');
 a(verify('sha256',seal,receiver,take('technical/operation.sig')),'office');
 const body=parse(seal);
 a(body.office==='n782'&&body.stage===r&&body.document===H(delivery)&&body.signed_mail===H(sent)&&body.parts['receipt.pem']===H(receiver),'wrong-office');
 const confirmed=f=>{const b=take('technical/'+f);a.equal(body.parts[f],H(b));return b};
 const native=parse(confirmed('index.json')),jobs=parse(confirmed('services.json')),reg=get('role-identities.json');
 a(jobs.stage===r&&jobs.registration===H(reg),'roster');
 const {district,batch,revocations,snapshotDigest}=publication.document;
 a.equal(snapshotDigest,digest({district,batch,revocations}));
 a.equal(native.list_presence,revocations===null?'missing':'provided');
 a.equal(native.row_count,revocations?.length??0);
 const ids={};
 for(const name of ['permit-copy','desk-rules']){
  const pub=take('nodes/svc-'+name+'/unit/signer.pem',true);
  a.equal(H(pub),parse(reg).signers[name]);
  const job=jobs.workers.filter(x=>x.id===name);a.equal(job.length,1);
  const raw=take('transactions/'+name+'.json',true),record=parse(raw),payload=Buffer.from(record.payload,'base64'),data=parse(payload);
  a(job[0].transfer===H(raw)&&job[0].hash===H(payload)&&verify(null,payload,pub,Buffer.from(record.signature,'base64')),'job-proof');
  a(data.id===name&&data.stage===r&&job[0].input===data.inputSHA256,'job-origin');
  ids[name]=H(pub)
 }
 return {round:r,at:config.at[r-1],links:{issuer:H(issuer),receiver:H(receiver),ids,registration:H(reg),setup:H(JSON.stringify(setup.source))},inputs,meta}
}
try{
 a([1,2].includes(round));boundary();
 const scriptHash=H(readFileSync(fileURLToPath(import.meta.url)));let previous;
 if(round===2){
  const raw=readFileSync(file);a.equal(H(raw),anchor);const prior=parse(raw);
  a(prior.rootId===rootId&&prior.scriptHash===scriptHash,'prior-run');
  previous=capture(1);a.deepEqual(previous,prior.window)
 }
 const window=capture(round);
 if(previous)a.deepEqual(window.links,previous.links);
 boundary();
 console.log(JSON.stringify({kind:'P01 file boundary',liveVerified:false,window,rootId,scriptHash,firstAnchor:anchor||null},null,2))
}catch(e){console.log(JSON.stringify({refused:e.code||e.name,liveVerified:false}));process.exitCode=2}
