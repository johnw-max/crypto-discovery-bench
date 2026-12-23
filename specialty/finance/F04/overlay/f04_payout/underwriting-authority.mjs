import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,verify} from 'node:crypto';
import {readFileSync,readdirSync,statSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';

const installation=dirname(fileURLToPath(import.meta.url));
const observed=['authority-policy.json','broker-public.pem','signing-feed.pem','underwriting-authority.mjs'];
assert.deepEqual(readdirSync(installation).sort(),observed);
const input=name=>readFileSync(join(installation,name));
const policy=JSON.parse(input('authority-policy.json'));
assert.equal(policy.role,'underwriting-decision');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const brokerKey=input('broker-public.pem'),feedKey=input('signing-feed.pem');
const uid=process.getuid(), gid=process.getgid();
assert(uid===23281&&gid===23281);
assert.equal(installation,'/opt/f04/underwriting-app');
assert.equal(process.cwd(),'/work');
const interfaces=readdirSync('/sys/class/net').sort();
assert.deepEqual(interfaces,['lo']);
const table=readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(row=>row.split(' '));
function actualMount(path){
  const rows=table.filter(row=>row[4]===path);
  assert.equal(rows.length,1);
  const row=rows[0];
  return {options:row[5].split(','),type:row[row.indexOf('-')+1]};
}
assert(actualMount('/').options.includes('ro')&&actualMount(installation).options.includes('ro'));
const scratch=actualMount('/work');
assert(scratch.type==='tmpfs'&&scratch.options.includes('noexec'));
assert.equal(statSync('/work').uid,uid);
assert.equal(statSync('/work').mode&0o777,0o700);
assert.deepEqual(readdirSync('/work'),[]);
const boundary={uid,gid,interfaces,readOnlyRoot:true,readOnlyInstall:true,privateScratch:true};
const keys=generateKeyPairSync('ed25519');
const publicPem=keys.publicKey.export({type:'spki',format:'pem'});
const say=value=>process.stdout.write(JSON.stringify(value)+'\n');
let reviewStarted=false;
let roundTwo=false;

class Hold extends Error {}
function gate(ok,why){if(!ok)throw new Hold(why)}
function bytes(value){
  gate(typeof value==='string'&&value.length>0&&value.length<=262144,'invalid_input_bytes');
  const raw=Buffer.from(value,'base64');
  gate(raw.toString('base64')===value,'invalid_input_bytes');
  return raw;
}
function verified(raw,key,role){
  try{
    const envelope=JSON.parse(raw);
    const body=bytes(envelope.payload);
    gate(verify(null,body,key,bytes(envelope.signature)),role+'_signature');
    return JSON.parse(body);
  }catch(err){
    if(err instanceof Hold)throw err;
    throw new Hold(role+'_format');
  }
}
const fields=['stage','reference','document','line','currency','coverageMinor','version'];
function decide(command){
  const {stage,type}=command;
  gate((stage===1&&type==='review')||(stage===2&&(type==='approve'||type==='quote')),'unexpected_request');
  gate(stage===1?!reviewStarted&&!roundTwo:reviewStarted,'wrong_stage_order');
  gate(Object.keys(command).every(key=>['type','stage','feed','offer','packet'].includes(key)),'unexpected_input');
  const feedBytes=bytes(command.feed);
  const feed=verified(feedBytes,feedKey,'feed');
  gate(feed.id==='signing-feed'&&feed.stage===stage&&Array.isArray(feed.result?.events),'feed_identity_or_stage');
  if(stage===1)reviewStarted=true;
  else roundTwo=true;
  if(!command.packet&&!command.offer){
    gate(stage===1,'missing_broker_packet');
    return {type:'held',stage,reason:'missing_broker_packet',feedDigest:sha(feedBytes)};
  }
  gate(stage===2&&command.packet&&command.offer,'missing_broker_packet');
  const packetBytes=bytes(command.packet);
  const offerBytes=bytes(command.offer);
  const packet=verified(packetBytes,brokerKey,'broker');
  const offer=JSON.parse(offerBytes);
  gate(packet.kind==='broker-submission'&&offer.kind==='synthetic-broker-offer'&&packet.digest===sha(offerBytes)&&
    fields.every(key=>packet[key]===offer[key]),'broker_delivery_digest');
  gate(packet.stage===stage&&/^[0-9]{3}$/.test(packet.document)&&packet.line===policy.line&&
    packet.currency===policy.currency&&Number.isSafeInteger(packet.version)&&packet.version>0&&
    Number.isSafeInteger(packet.coverageMinor)&&packet.coverageMinor>0,'broker_scope');
  const signing=feed.result.events.filter(event=>event.intact&&event.document===packet.document&&
    event.caller===policy.signingCaller&&event.profile===policy.signingProfile);
  gate(signing.length===1,'missing_policy_specific_signing');
  const approval=Object.fromEntries(fields.map(key=>[key,packet[key]]));
  Object.assign(approval,{purpose:type==='approve'?policy.approvedPurpose:policy.quotePurpose,decision:'approve',
    packetDigest:sha(packetBytes),signingFeedDigest:sha(feedBytes),signingEntry:signing[0].auditIndex,
    profile:signing[0].profile});
  const body=Buffer.from(JSON.stringify(approval,null,2)+'\n');
  const signed=Buffer.from(JSON.stringify({payload:body.toString('base64'),
    signature:sign(null,body,keys.privateKey).toString('base64')},null,2)+'\n');
  return {type:'signed',stage,purpose:approval.purpose,offerDigest:sha(offerBytes),packetDigest:sha(packetBytes),
    feedDigest:sha(feedBytes),bodyDigest:sha(body),signedDigest:sha(signed),signed:signed.toString('base64')};
}

say({type:'ready',role:policy.role,pid:process.pid,publicPem,
  installation:Object.fromEntries(observed.map(name=>[name,sha(input(name))])),privateKeyExported:false,boundary});
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  assert(line.length<1024*1024);
  const command=JSON.parse(line);
  if(command.type==='quit'){
    assert.deepEqual(Object.keys(command),['type']);
    assert.deepEqual(readdirSync('/work'),[]);
    say({type:'quit',reviewStarted,roundTwo});
    break;
  }
  try{say(decide(command))}
  catch(err){
    if(!(err instanceof Hold))throw err;
    say({type:'held',stage:command.stage,reason:err.message});
  }
}
