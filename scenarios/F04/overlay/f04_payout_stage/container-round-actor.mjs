import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync,createPublicKey} from 'node:crypto';
import {createInterface} from 'node:readline';
import {readFileSync,readdirSync,mkdtempSync,writeFileSync,openSync,closeSync,rmSync,statSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {sha,readSigned} from './identity-wire.mjs';
import {fixtureIdentity,publicIdentity,sendSigned,startArchive,wrongIdentityFailure} from './direct-tls.mjs';

const app=dirname(fileURLToPath(import.meta.url));
const cfg=JSON.parse(readFileSync(join(app,'role.json')));
const isPayout=cfg.role==='n379';
assert(isPayout || cfg.role==='n381');
const friend=isPayout?'n381':'n379';
const ownModule=isPayout?'payout-role.mjs':'archive-role.mjs';
const oppositeModule=isPayout?'archive-role.mjs':'payout-role.mjs';
const work='/work';
assert.equal(app,'/opt/f04/'+cfg.role+'-app');
assert.equal(process.getuid(),cfg.uid);
assert.equal(process.getgid(),cfg.uid);
assert.notEqual(cfg.uid,0);
assert.equal(statSync(work).uid,cfg.uid);
assert.equal(statSync(work).mode&0o777,0o700);
assert.deepEqual(readdirSync(work),[]);
const keys=['approval.json','approval.pub.pem','claim.json','claim.pub.pem',...(isPayout?['queue-view.json']:[])].sort();
const pair=generateKeyPairSync('ed25519');
const publicPem=pair.publicKey.export({type:'spki',format:'pem'});
const tlsIdentity=fixtureIdentity(cfg.role);
const reply=o=>process.stdout.write(JSON.stringify(o)+'\n');
function unreadable(path) {
  try {
    const fd=openSync(path,'r');
    closeSync(fd);
  } catch(error) {
    if(['ENOENT','EACCES','EPERM'].includes(error.code))return error.code;
    throw error;
  }
  throw new Error('unexpected cross-role material access: '+path);
}
const checkedPaths=[
  '/opt/f04/'+friend+'-app','/opt/f04/'+friend+'-app/'+oppositeModule,
  '/opt/f04/'+friend+'-input','/work/'+friend+'-private.pem','/work/'+cfg.role+'-private.pem'
];
const mounts=readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(s=>s.split(' '));
function mount(path){
  const match=mounts.filter(x=>x[4]===path);
  assert.equal(match.length,1,'expected a distinct mount: '+path);
  return {options:match[0][5].split(','),type:match[0][match[0].indexOf('-')+1]};
}
const root=mount('/'),installed=mount(app),scratch=mount(work);
assert(root.options.includes('ro')&&installed.options.includes('ro'));
assert(scratch.type==='tmpfs'&&scratch.options.includes('rw')&&scratch.options.includes('noexec'));
const interfaces=['eth0','lo'];
assert.deepEqual(readdirSync('/sys/class/net').sort(),interfaces);
const installedFiles=readdirSync(app).sort();
assert.deepEqual(installedFiles,['actor.mjs','direct-tls.mjs','identity-wire.mjs','role.json',ownModule].sort());
const result={type:'ready',role:cfg.role,uid:process.getuid(),gid:process.getgid(),publicPem,
  installed:Object.fromEntries(installedFiles.map(f=>[f,sha(readFileSync(join(app,f)))])),
  root,installation:installed,scratch,interfaces,tlsCertificate:tlsIdentity.cert,
  tlsFingerprint:publicIdentity(tlsIdentity.cert,cfg.role),
  oppositePaths:Object.fromEntries(checkedPaths.map(path=>[path,unreadable(path)])),
  phaseInputsBeforeAdmission:readdirSync(work)};
reply(result);
let peer=null, latest=0, approvedFiles=null, link=null, server=null, last=null;
for await (const line of createInterface({input:process.stdin,crlfDelay:Infinity})) {
  assert(line.length<=262144);
  const cmd=JSON.parse(line);
  if (cmd.type==='quit'){
    assert.deepEqual(readdirSync(work),[]);
    if(server)await server.close();
    reply({type:'quit',remainingWork:[]});
    break;
  }
  if (cmd.type==='peer'){
    assert(!peer && latest===0 && cmd.role===friend && typeof cmd.publicPem==='string' && cmd.publicPem.length<4096);
    assert(createPublicKey(cmd.publicPem).asymmetricKeyType==='ed25519' && sha(cmd.publicPem)!==sha(publicPem));
    peer=cmd.publicPem;
    assert.equal(publicIdentity(cmd.tlsCertificate,friend),cmd.tlsFingerprint);
    link={localIp:cmd.ownIp,archiveIp:isPayout?cmd.peerIp:cmd.ownIp,archiveCert:isPayout?cmd.tlsCertificate:tlsIdentity.cert};
    if(!isPayout)server=await startArchive({ip:cmd.ownIp,peerIp:cmd.peerIp,identity:tlsIdentity,
      peerCert:cmd.tlsCertificate,receive(message){
        const answer=perform({type:'receive',stage:message.stage,delivery:message.delivery});
        assert.equal(answer.type,'result');
        last={delivery:message.delivery,receipt:answer.payload};
        return answer.payload;
      }});
    reply({type:'peer',fingerprint:sha(peer),tlsFingerprint:cmd.tlsFingerprint,listenPort:server?.port??null});
    continue;
  }
  assert(peer);
  if (cmd.type==='attest'){
    assert.equal(cmd.stage,latest+1);
    assert.strictEqual(approvedFiles,null);
    assert.deepEqual(readdirSync(work),[]);
    reply({type:'attested',stage:cmd.stage,uid:process.getuid(),gid:process.getgid(),
      installed:Object.fromEntries(installedFiles.map(f=>[f,sha(readFileSync(join(app,f)))])),
      interfaceNames:readdirSync('/sys/class/net').sort(),scratchEntries:readdirSync(work),
      admittedInput:false});
    continue;
  }
  if (cmd.type==='retire'){
    assert(approvedFiles && cmd.stage===latest);
    assert.deepEqual(readdirSync(work),[]);
    for(const bytes of Object.values(approvedFiles))bytes.fill(0);
    approvedFiles=null;
    last=null;
    reply({type:'retired',stage:latest,admittedInput:false,scratchEntries:[]});
    continue;
  }
  if (cmd.type==='release'){
    assert.strictEqual(approvedFiles,null);
    assert.equal(cmd.stage,latest+1);
    assert(cmd.stage<=2);
    assert.deepEqual(Object.keys(cmd.files).sort(),keys);
    const releaseFiles=Object.fromEntries(Object.entries(cmd.files).map(([k,v])=>{
      assert(typeof v==='string' && v.length<65536);
      return [k,Buffer.from(v,'base64')];
    }));
    approvedFiles=releaseFiles;
    latest=cmd.stage;
    reply({type:'released',stage:latest,files:Object.fromEntries(keys.map(k=>[k,sha(approvedFiles[k])]))});
    continue;
  }
  assert(approvedFiles && latest===cmd.stage);
  if(isPayout&&cmd.type==='dispatch'){
    assert.deepEqual(Object.keys(cmd).sort(),['port','stage','type']);
    const sent=perform({type:'emit',stage:latest});
    assert.equal(sent.type,'result');
    const arg={...link,port:cmd.port,stage:latest,delivery:sent.payload};
    const once=await sendSigned({...arg,identity:tlsIdentity});
    const again=await sendSigned({...arg,identity:tlsIdentity});
    assert.deepEqual(again,once);
    await assert.rejects(sendSigned({...arg,identity:fixtureIdentity('n379')}),wrongIdentityFailure);
    const confirmed=perform({type:'read-ack',stage:latest,delivery:sent.payload,receipt:once.receipt});
    assert.equal(confirmed.type,'result');
    const wrongAck=perform({type:'read-ack',stage:latest,delivery:sent.payload,receipt:sent.payload});
    assert.deepEqual(wrongAck,{type:'refused',reason:'archive_signature'});
    reply({type:'dispatched',stage:latest,payout:sent.payload,receipt:once.receipt,
      validated:confirmed.payload,sentProof:once.transport,repeat:true,wrongTlsIdentityRejected:true,
      control:wrongAck.reason});
    continue;
  }
  if(!isPayout&&cmd.type==='receive-proof'){
    assert.deepEqual(Object.keys(cmd).sort(),['stage','type']);
    assert(last);
    const seen=server.snapshot(latest);
    const delivered=readSigned(Buffer.from(last.delivery,'base64'),peer,'payout');
    const mutated=JSON.parse(Buffer.from(last.delivery,'base64').toString());
    mutated.payload=Buffer.from(JSON.stringify({...delivered,paymentObserved:true})).toString('base64');
    const forged=Buffer.from(JSON.stringify(mutated)).toString('base64');
    const controls=[];
    for(const [input,reason] of [
      [{delivery:forged},'payout_signature'],[{delivery:last.receipt},'payout_signature'],
      [{delivery:last.delivery,omitApproval:true},'missing_approval.json'],
      [{delivery:last.delivery,noKey:true},'missing_own_signing_credential']
    ]){
      const result=perform({type:'receive',stage:latest,...input});
      assert.deepEqual(result,{type:'refused',reason});
      controls.push(reason);
    }
    reply({type:'received-proof',stage:latest,transport:seen,controls});
    continue;
  }
  throw new Error('no application payloads via the control channel');
}

function perform(cmd){
  assert(approvedFiles && latest===cmd.stage);
  assert((isPayout?['emit','read-ack']:['receive']).includes(cmd.type));
  const folder=mkdtempSync(join(work,'action-'));
  try {
    const save=(name,bytes)=>writeFileSync(join(folder,name),bytes,{flag:'wx',mode:0o600});
    if(cmd.type!=='read-ack'){
      for(const f of keys)if(!(f==='approval.json'&&cmd.omitApproval===true))save(f,approvedFiles[f]);
    }
    save(cfg.role+'.pub.pem',publicPem);
    save(friend+'.pub.pem',peer);
    for(const k of ['delivery','receipt'])if(typeof cmd[k]==='string'){
      assert(cmd[k].length<65536);
      save(k+'.json',Buffer.from(cmd[k],'base64'));
    }
    const secret=cmd.noKey===true||cmd.type==='read-ack'?'':
      pair.privateKey.export({type:'pkcs8',format:'pem'});
    const child=spawnSync(process.execPath,[join(app,ownModule),cmd.type,folder,String(latest)],
      {cwd:app,input:secret,env:{},timeout:7000,maxBuffer:65536});
    if(child.error)throw child.error;
    if(child.status===3){
      assert.equal(child.stdout.length,0);
      return {type:'refused',reason:JSON.parse(child.stderr).reason};
    }else{
      assert.equal(child.status,0,child.stderr.toString());
      return {type:'result',payload:child.stdout.toString('base64')};
    }
  } finally {rmSync(folder,{recursive:true,force:true});}
}
