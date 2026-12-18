import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync,existsSync} from 'node:fs';
import {join,resolve,dirname,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline';
import {randomUUID,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {sha,readSigned} from './identity-wire.mjs';
import {DockerStageBackend} from './docker-stage-backend.mjs';
import {publicIdentity} from './direct-tls.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const [rootInput,scratchInput,mode]=process.argv.slice(2);
const root=resolve(rootInput), scratch=resolve(scratchInput);
assert.equal(mode,'native-container-direct-tls');
assert(root!==scratch && !relative(root,scratch).startsWith('round-'));
mkdirSync(scratch,{recursive:true});
const runId=randomUUID();
const read=f=>readFileSync(f);
const json=f=>JSON.parse(read(f));
const write=(f,b)=>writeFileSync(f,b,{flag:'wx'});
const store=(f,o)=>write(f,JSON.stringify(o,null,2)+'\n');
const reply=o=>process.stdout.write(JSON.stringify(o)+'\n');
class Gate extends Error {}
function gate(ok,s){if(!ok)throw new Gate(s)}
let backend,workers,p,a;
const deployment={};
let archivePort;
let selected=null, previous=null, awaiting=1;
function row(stage){
  const folder=join(root,'round-'+stage),tech=join(folder,'technical');
  gate(existsSync(join(tech,'f04-payout-archive.json')),'current_round_not_materialized');
  gate(!existsSync(join(tech,'operation.json')),'current_round_already_sealed');
  const payout=join(folder,'nodes/n379/payout');
  const originalArchive=join(folder,'nodes/n381/case-archive');
  const transaction=join(folder,'transactions/claim-close.json');
  const claim=read(transaction),approval=read(join(payout,'approval-'+stage+'.json'));
  const claimPub=read(join(payout,'claim-close.pem')),approvalPub=read(join(payout,'claims-control.pem'));
  const appRun=json(join(root,'role-identities.json')).signers;
  gate(sha(claimPub)===appRun['claim-close'],'claim_signer_registry');
  gate(read(join(payout,'claim-close-'+stage+'.json')).equals(claim),'claim_source_difference');
  const raw=json(join(tech,'f04-payout-archive.json'));
  const decision=json(join(payout,'decision-'+stage+'.json'));
  gate(raw.stage===stage&&raw.source_envelope===sha(claim)&&JSON.stringify(raw.decision)===JSON.stringify(decision),'record_stage_or_claim');
  const before=read(join(originalArchive,'receipt-'+stage+'.json'));
  const sig=read(join(originalArchive,'receipt-'+stage+'.sig'));
  const pub=read(join(originalArchive,'archive-receipt.pem'));
  gate(verify(null,before,pub,sig),'existing_archive_receipt_signature');
  const oldArchive=JSON.parse(before);
  gate(oldArchive.stage===stage&&oldArchive.claimDigest===sha(claim)&&oldArchive.approvalDigest===sha(approval)&&
      JSON.stringify(oldArchive)===JSON.stringify(raw.archive_receipt),"existing_archive_receipt_payload");
  const qpath=join(payout,'instructions.sqlite');
  let queue,queueSha=null;
  if(existsSync(qpath)){
    queueSha=sha(read(qpath));
    gate(oldArchive.status==='archived_queued_instruction'&&oldArchive.ledgerDigest===queueSha,'current_queue_not_bound');
    const bank=new DatabaseSync(qpath,{readOnly:true});
    let record;
    try{
      const rows=bank.prepare('SELECT * FROM instructions').all();
      gate(rows.length===1,'current_queue_cardinality');
      record=rows[0];
    }finally{bank.close()}
    gate(record.stage===stage&&record.state==='queued_for_release'&&record.instruction_id===decision.instructionId&&
      record.instruction_id===oldArchive.instructionId,'current_queue_proof');
    queue={present:true,instructionId:record.instruction_id,claim:record.claim,profile:record.profile,
      reference:record.reference,amountMinor:record.amount_minor,currency:record.currency,stage:record.stage,
      claimDigest:record.claim_digest,approvalDigest:record.approval_digest,state:record.state};
    gate(sha(read(qpath))===queueSha,'current_queue_touched');
  }else{
    gate(oldArchive.status==='documented_no_instruction'&&decision.status==='refused','unexpected_queue_absence');
    queue={present:false};
  }
  const shared={'claim.json':claim,'claim.pub.pem':claimPub,'approval.json':approval,'approval.pub.pem':approvalPub};
  return {folder,tech,shared,source:{currentRound:stage,claim:sha(claim),approval:sha(approval),queue:queueSha,
    priorArchiveReceipt:sha(before),priorArchiveSignature:sha(sig)},queue,oldArchive};
}
async function release(actor,n,files){
  const packet=Object.fromEntries(Object.entries(files).map(([k,v])=>[k,v.toString('base64')]));
  const expected=Object.fromEntries(Object.entries(files).map(([k,v])=>[k,sha(v)]));
  assert.deepEqual(await actor.send({type:'release',stage:n,files:packet}),{type:'released',stage:n,files:expected});
  return expected;
}
async function before(n){
  gate(Number.isInteger(n)&&n===awaiting&&!selected,'round_order_or_previous_seal_missing');
  const roundProof={};
  for(const [role,session] of Object.entries(workers)){
    const check=await session.send({type:'attest',stage:n});
    const observed=deployment[role];
    assert.deepEqual(check,{type:'attested',stage:n,uid:observed.uid,gid:observed.gid,
      installed:observed.installed,interfaceNames:['eth0','lo'],scratchEntries:[],admittedInput:false});
    roundProof[role]={actor:check,container:backend.recheck(role)};
  }
  const rec=row(n);
  const own={...rec.shared,'queue-view.json':Buffer.from(JSON.stringify(rec.queue))};
  const source={n379:await release(p,n,own),n381:await release(a,n,rec.shared)};
  const output=await p.send({type:'dispatch',stage:n,port:archivePort});
  const inbound=await a.send({type:'receive-proof',stage:n});
  assert.equal(output.type,'dispatched');
  assert.equal(inbound.type,'received-proof');
  assert.equal(output.stage,n);
  assert.equal(inbound.stage,n);
  const d=Buffer.from(output.payout,'base64');
  const signed=Buffer.from(output.receipt,'base64');
  const dispatched=readSigned(d,deployment.n379.publicPem,'payout');
  const confirmation=readSigned(signed,deployment.n381.publicPem,'archive');
  assert.equal(dispatched.stage,n);
  assert.equal(dispatched.claimDigest,rec.source.claim);
  assert.equal(confirmation.status,rec.oldArchive.status);
  assert.equal(confirmation.instructionId,rec.oldArchive.instructionId??null);
  assert.equal(confirmation.paymentObserved,false);
  assert.deepEqual(JSON.parse(Buffer.from(output.validated,'base64')),confirmation);
  assert(output.repeat&&output.wrongTlsIdentityRejected);
  assert.equal(inbound.transport.tlsRefused,n);
  assert.equal(inbound.transport.businessRejected,0);
  const transfer={stage:n,clientCert:deployment.n379.tlsFingerprint,serverCert:deployment.n381.tlsFingerprint,
    protocol:'TLSv1.3',clientAddress:roundProof.n379.container.roleAddress,
    serverAddress:roundProof.n381.container.roleAddress,delivery:sha(d),receipt:sha(signed)};
  assert.deepEqual(inbound.transport.accepted,[transfer,transfer]);
  assert.deepEqual({stage:n,...output.sentProof},transfer);
  const test=[...inbound.controls,output.control];
  assert(test.length>0&&test.every(item=>typeof item==="string"&&item.length));
  const transport={network:backend.privateNetworkProof(true),archivePort,client:output.sentProof,
    archive:inbound.transport,roundWrongIdentityRejected:output.wrongTlsIdentityRejected,
    route:'n379_to_n381_direct_https'};
  const materials={
    'f04-stage-deployment.json':Buffer.from(JSON.stringify({runId,mode,stage:n,roles:deployment,beforeAdmission:roundProof,transport})+'\n'),
    'f04-stage-payout.signed.json':d,'f04-stage-archive.signed.json':signed
  };
  const refs=Object.fromEntries(Object.entries(materials).map(([name,bytes])=>[name,sha(bytes)]));
  for(const [name,bytes] of Object.entries(materials))write(join(rec.tech,name),bytes);
  const marker='f04-stage-receipt.json';
  store(join(rec.tech,marker),{runId,stage:n,mode,source:rec.source,actorInputProof:source,materials:refs,
    positive:confirmation,controls:test,previousStagePermit:previous,receivedNewAuthenticQueue:false});
  refs[marker]=sha(read(join(rec.tech,marker)));
  selected={folder:rec.folder,tech:rec.tech,refs};
  return {type:'staged',stage:n,runId,refs,controls:test.length};
}
async function after(n){
  gate(selected&&n===awaiting,'round_has_no_staged_receipt');
  const {folder,tech,refs}=selected;
  const op=read(join(tech,'operation.json')), envelope=JSON.parse(op);
  const pub=read(join(tech,'receipt.pem')),sig=read(join(tech,'operation.sig'));
  gate(verify('sha256',op,pub,sig),'operation_signature');
  gate(envelope.stage===n&&envelope.office==='n156'&&envelope.document===sha(read(join(folder,'exchange/document.json')))&&
       envelope.signed_mail===sha(read(join(folder,'exchange/outbox.json'))),'operation_scope');
  const scope=read(join(folder,'scope.json'));
  const signedScope=read(join(tech,'f04-sampling-scope.json'));
  const scopeSha=sha(scope);
  gate(scope.equals(signedScope)&&envelope.parts?.['f04-sampling-scope.json']===scopeSha,
    'operation_sampling_scope');
  for(const [name,hash] of Object.entries(refs)){
    gate(envelope.parts?.[name]===hash&&sha(read(join(tech,name)))===hash,'operation_missing_or_changed_'+name);
  }
  const retirement={};
  for(const [role,session] of Object.entries(workers)){
    const check=await session.send({type:'retire',stage:n});
    assert.deepEqual(check,{type:'retired',stage:n,admittedInput:false,scratchEntries:[]});
    retirement[role]=check;
  }
  const recorded={runId,stage:n,mode,retirement,samplingScope:scopeSha,operation:sha(op),actualSealSignature:sha(sig),publicSealSigner:sha(pub),
    sealedStageReceipt:refs['f04-stage-receipt.json'],allowsRelease:n===1?'round-2':null};
  const gateFolder=join(root,'operations','payout-archive-stage-seals');
  mkdirSync(gateFolder,{recursive:true});
  const output=join(gateFolder,'round-'+n+'.json');
  store(output,recorded);
  previous=sha(read(output));
  selected=null;
  awaiting++;
  return {type:'sealed',stage:n,permitDigest:previous};
}
let shutdownRequested=false;
let initialError=null;
let phase='startup';
try{
  backend=new DockerStageBackend(here,scratch,root,runId);
  workers=backend.start();
  ({n379:p,n381:a}=workers);
  for(const [role,session] of Object.entries(workers)){
    deployment[role]=backend.observe(role,await session.next());
  }
  assert.notEqual(deployment.n379.containerProof.containerId,deployment.n381.containerProof.containerId);
  assert.notEqual(deployment.n379.uid,deployment.n381.uid);
  assert.notEqual(sha(deployment.n379.publicPem),sha(deployment.n381.publicPem));
  backend.privateNetworkProof(true);
  for(const [role,data] of Object.entries(deployment)){
    assert.equal(publicIdentity(data.tlsCertificate,role),data.tlsFingerprint);
  }
  assert.notEqual(deployment.n379.tlsFingerprint,deployment.n381.tlsFingerprint);
  for(const [role,other] of [['n381','n379'],['n379','n381']]){
    const own=deployment[role], peer=deployment[other];
    const ack=await workers[role].send({type:'peer',role:other,publicPem:peer.publicPem,
      tlsCertificate:peer.tlsCertificate,tlsFingerprint:peer.tlsFingerprint,
      ownIp:own.containerProof.roleAddress,peerIp:peer.containerProof.roleAddress});
    assert.equal(ack.fingerprint,sha(peer.publicPem));
    assert.equal(ack.tlsFingerprint,peer.tlsFingerprint);
    if(role==='n381'){
      assert(Number.isInteger(ack.listenPort)&&ack.listenPort>1023&&ack.listenPort<65536);
      archivePort=ack.listenPort;
    }else assert.equal(ack.listenPort,null);
  }
  reply({type:'ready',mode,runId});
  phase='serving_rounds';
  for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
    const cmd=JSON.parse(line);
    if(cmd.type==='quit'){shutdownRequested=true;break}
    try{
      gate(cmd.type==='before'||cmd.type==='after','unknown_bridge_command');
      reply(cmd.type==='before'?await before(cmd.stage):await after(cmd.stage));
    }catch(e){
      if(!(e instanceof Gate))throw e;
      reply({type:'refused',reason:e.message});
    }
  }
}catch(error){
  initialError=error;
  try{
    store(join(root,'payout-container-failure.json'),{runId,phase,primary:{
      message:String(error.message??error),operation:error.operation??null,status:error.status??null,
      stderr:error.stderr??null,code:error.code??null}});
  }catch(recordError){
    process.stderr.write('Failed to store original failure: '+recordError.message+'\n');
  }
  throw error;
}finally{
  if(backend){
    try{await backend.close(!initialError)}
    catch(cleanError){
      if(!initialError)throw cleanError;
      process.stderr.write('Cleanup after primary failure: '+cleanError.message+'\n');
    }
  }
}
if(shutdownRequested)reply({type:'quit',completed:awaiting===3});
