import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync,sign,verify} from 'node:crypto';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync,statSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';

const app=dirname(fileURLToPath(import.meta.url));
const area='/work';
const mailbox='/mail';
const identity=23282;
const database=join(area,'policies.sqlite');
const program=join(app,'policy-issue.mjs');
const inputNames=['binder','feed','offer','packet'];
const trust={'feed':'signing-feed.pem','broker':'broker-public.pem','binder':'underwriting-public.pem'};
const files=['policy-worker.mjs','policy-issue.mjs',...Object.values(trust)].sort();
const sha=value=>createHash('sha256').update(value).digest('hex');
const fileSha=path=>existsSync(path)?sha(readFileSync(path)):null;
assert.equal(app,'/opt/f04/policy-app');
assert.equal(process.cwd(),area);
assert.equal(process.getuid(),identity);
assert.equal(process.getgid(),identity);
assert.equal(statSync(area).uid,identity);
assert.equal(statSync(area).mode&0o777,0o700);
assert.deepEqual(readdirSync(area),[]);
assert.deepEqual(readdirSync(app).sort(),files);
const interfaces=readdirSync('/sys/class/net').sort();
assert.deepEqual(interfaces,['lo']);
const mounts=readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(line=>line.split(' '));
function mount(path){
  const listed=mounts.filter(record=>record[4]===path);
  assert.equal(listed.length,1);
  const row=listed[0];
  return {options:row[5].split(','),type:row[row.indexOf('-')+1]};
}
assert(mount('/').options.includes('ro')&&mount(app).options.includes('ro')&&mount(mailbox).options.includes('ro'));
const work=mount(area);
assert(work.type==='tmpfs'&&work.options.includes('noexec')&&work.options.includes('nodev')&&work.options.includes('nosuid'));
const keys=generateKeyPairSync('ed25519');
const publicPem=keys.publicKey.export({format:'pem',type:'spki'});
const installation=Object.fromEntries(files.map(file=>[file,fileSha(join(app,file))]));
const reply=o=>process.stdout.write(JSON.stringify(o)+'\n');
const maxArtifact=262144;
function parse(text){
  assert(typeof text==='string'&&text.length>0&&text.length<=maxArtifact);
  const bytes=Buffer.from(text,'base64');
  assert.equal(bytes.toString('base64'),text);
  return bytes;
}

reply({type:'ready',role:'policy-register',namespacePid:process.pid,publicPem,installation,privateKeyExported:false,
  inside:{uid:identity,gid:identity,interfaces,readOnlyRoot:true,readOnlyInstall:true,privateScratch:true}});

let closed=0;
let held=null;
let issued=null;
let repeated=false;
const measured=[];
const delivered=new Map();
let pulls=[];
const labels=['warehouse-v2','warehouse-v1-control','different-business-caller'];
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  assert(line.length<1048576);
  const cmd=JSON.parse(line);
  if(cmd.type==='quit'){
    assert.deepEqual(Object.keys(cmd),['type']);
    assert(readdirSync(area).every(name=>name==='policies.sqlite'));
    reply({type:'quit',closed,privateKeyExported:false});
    break;
  }
  assert.equal(cmd.stage,closed+1);
  assert(cmd.stage<=2);
  if(cmd.type==='pull'){
    assert.deepEqual(Object.keys(cmd).sort(),['label','stage','type']);
    const label=cmd.label;
    let result={type:'pulled',stage:cmd.stage,label};
    if(cmd.stage===1){
      assert.equal(label,null);
      const names=readdirSync(mailbox);
      assert.deepEqual(names,[]);
      result={...result,status:'empty',files:0};
    }else{
      assert(labels.includes(label));
      const delivery=JSON.parse(readFileSync(join(mailbox,label+'.json')));
      assert.deepEqual(Object.keys(delivery).sort(),['offer','packet']);
      const offer=parse(delivery.offer);
      const packet=parse(delivery.packet);
      const envelope=JSON.parse(packet);
      const payload=parse(envelope.payload);
      const signature=parse(envelope.signature);
      assert(verify(null,payload,readFileSync(join(app,trust.broker)),signature));
      const claim=JSON.parse(payload);
      assert(claim.kind==='broker-submission'&&claim.stage===cmd.stage&&claim.digest===sha(offer));
      const previous=delivered.get(label);
      result={...result,offerSha256:sha(offer),packetSha256:sha(packet)};
      if(previous){
        assert.deepEqual(previous,{offer,packet});
        result.status='duplicate';
      }else{
        delivered.set(label,{offer,packet});
        result={...result,status:'received',...delivery};
      }
    }
    pulls.push(Object.fromEntries(Object.entries(result).filter(([key])=>!['offer','packet'].includes(key))));
    reply(result);
    continue;
  }
  if(cmd.type==='attempt'){
    assert.deepEqual(Object.keys(cmd).sort(),['delivery','inputs','stage','type']);
    assert.deepEqual(Object.keys(cmd.inputs).sort(),inputNames);
    const request=mkdtempSync(join(area,'inputs-'));
    try{
      const supplied={};
      for(const name of inputNames){
        const value=cmd.inputs[name];
        const path=join(request,name+'.json');
        const fromMailbox=cmd.delivery!==null&&(name==='offer'||name==='packet');
        if(fromMailbox)assert(value===null&&delivered.has(cmd.delivery));
        if(value!==null||fromMailbox){
          const payload=fromMailbox?delivered.get(cmd.delivery)[name]:parse(value);
          writeFileSync(path,payload,{flag:'wx',mode:0o600});
        }
        supplied[name]=fileSha(path);
      }
      const before=fileSha(database);
      const child=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',program,database,
        join(request,'feed.json'),join(app,trust.feed),join(request,'packet.json'),join(app,trust.broker),
        join(request,'offer.json'),join(request,'binder.json'),join(app,trust.binder),String(cmd.stage)],{
        cwd:area,encoding:'utf8',timeout:8000,maxBuffer:65536,env:{},
      });
      if(child.error)throw child.error;
      assert(child.status===0||child.status===3);
      assert(child.status===0?child.stderr==='':child.stdout==='');
      const result=JSON.parse(child.status===0?child.stdout:child.stderr);
      const after=fileSha(database);
      if(child.status===3){
        assert.equal(result.status,'held');
        assert.equal(before,after);
        if(cmd.stage===1)held=result;
      }else{
        assert(cmd.stage===2&&(result.status==='issued_locally'||result.status==='idempotent'));
        if(result.status==='issued_locally'){
          assert(issued===null&&before===null&&after);
          issued=result;
        }else{
          assert(issued?.issueId===result.issueId&&before===after);
          repeated=true;
        }
      }
      measured.push({exit:child.status,inputs:supplied,before,after,status:result.status,reason:result.reason??null,delivery:cmd.delivery});
      reply({type:'attempt',stage:cmd.stage,pid:child.pid,exit:child.status,result,before,after,inputDigests:supplied,delivery:cmd.delivery});
    }finally{rmSync(request,{recursive:true,force:true});}
    continue;
  }
  assert.equal(cmd.type,'finalize');
  assert.deepEqual(Object.keys(cmd).sort(),['stage','type']);
  assert(readdirSync(area).every(name=>name==='policies.sqlite'));
  if(cmd.stage===1)assert(held?.reason==='missing_broker_packet'&&!existsSync(database));
  else assert(issued?.status==='issued_locally'&&repeated&&existsSync(database));
  const decision=cmd.stage===1?held:issued;
  const ledger=existsSync(database)?readFileSync(database):null;
  assert(!ledger||ledger.length<=maxArtifact);
  const sqlite=ledger===null?null:sha(ledger);
  const receipt=Buffer.from(JSON.stringify(decision,null,2)+'\n');
  const signature=sign(null,receipt,keys.privateKey);
  const stageProof=Buffer.from(JSON.stringify({stage:cmd.stage,ledgerSha256:sqlite,receiptSha256:sha(receipt),
    executedProgramSha256:installation['policy-issue.mjs'],attempts:measured,mailboxPulls:pulls},null,2)+'\n');
  const proofSignature=sign(null,stageProof,keys.privateKey);
  reply({type:'finalized',stage:cmd.stage,receipt:receipt.toString('base64'),signature:signature.toString('base64'),
    ledger:ledger?.toString('base64')??null,ledgerSha256:sqlite,signedProof:stageProof.toString('base64'),
    proofSignature:proofSignature.toString('base64')});
  measured.length=0;
  pulls=[];
  closed++;
}
