import fs from 'node:fs';
import crypto from 'node:crypto';
import readline from 'node:readline';
import assert from 'node:assert/strict';

// This single isolated process owns both application and negative-control keys.
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const policy=JSON.parse(fs.readFileSync('wallet-policy.json'));
const files=Object.fromEntries(['wallet-custody.mjs','wallet-policy.json'].map(name=>[name,hash(fs.readFileSync(name))]));
const uid=process.geteuid(),gid=process.getegid();
assert(process.platform==='linux' && process.pid===1 && uid===21004 && gid===uid);
assert.deepEqual(fs.readdirSync('/stage').sort(),Object.keys(files).sort());
const key=crypto.generateKeySync('aes',{length:256});
const alternate=crypto.generateKeySync('aes',{length:256});
const session=crypto.randomUUID();
const iv=Buffer.from('a65959a6','hex');
const cipher='id-aes256-wrap-pad';
assert(policy.algorithm==='AES-256-KWP' && crypto.getCiphers().includes(cipher));
const runtime={node:process.version,openssl:process.versions.openssl,platform:process.platform,pid:process.pid,euid:uid,egid:gid};
const emit=obj=>process.stdout.write(JSON.stringify(obj)+'\n');
let stage=0,active=null,holding=false,accepting=false,closing=false;
let handoff,operations,serials,prior,actors,install;
const route=(role,message)=>({kind:'route',role,message});
function perform(role,action,input){
  if(!policy.operations[role].includes(action))return ['denied_role'];
  if(action==='wrap'){
    assert(role==='issuer' && !handoff && JSON.parse(input).round===stage);
    const transform=crypto.createCipheriv(cipher,key,iv);
    return ['wrapped',Buffer.concat([transform.update(input),transform.final()])];
  }
  assert(role==='consumer');
  if(action==='open' && hash(input)===handoff.handoff && !accepting)return ['held_intake'];
  let plain;
  try {
    const transform=crypto.createDecipheriv(cipher,action==='alternate'?alternate:key,iv);
    plain=Buffer.concat([transform.update(input),transform.final()]);
  } catch{return ['rejected_integrity'];}
  const opened=JSON.parse(plain);
  if(action==='historical'){
    assert(stage===2 && opened.round===1 && hash(input)===prior);
    return ['historical_only',plain];
  }
  if(opened.round!==stage)return ['held_wrong_round'];
  assert(accepting && action==='open' && hash(input)===handoff.handoff && hash(plain)===handoff.input);
  return ['accepted',plain];
}
function exchange(x){
  assert(!closing && x.session===session);
  if(x.kind==='stop'){
    assert(!active && stage<=2);
    closing=true;
    return {kind:'stopped',actors,stage,session};
  }
  if(x.kind==='stage'){
    assert(!active && stage<2 && x.stage===stage+1);
    const ids={issuer:x.issuer,consumer:x.consumer,custody:process.pid};
    assert(Number.isInteger(ids.issuer) && Number.isInteger(ids.consumer) && ids.issuer>1 && ids.consumer>1 && ids.issuer!==ids.consumer);
    if(actors)assert.deepEqual(actors,ids);
    actors=ids;
    stage++;active='issuer';accepting=false;holding=false;
    operations=[];serials={issuer:0,consumer:0};handoff=null;
    install={stage,session,role:'custody',files,...runtime};
    return route(active,{kind:'stage',stage,session});
  }
  if(x.kind==='resume'){
    assert(active==='consumer' && holding && !accepting);
    accepting=true;holding=false;
    return route('consumer',{kind:'resume',stage});
  }
  const {role,msg}=x;
  assert(x.kind==='client' && active && !holding && active===role && x.pid===actors[role] && msg.stage===stage);
  if(msg.kind==='call'){
    const {action,serial}=msg;
    assert(serial===++serials[role]);
    const input=Buffer.from(msg.input,'base64');
    const [status,output=Buffer.alloc(0)]=perform(role,action,input);
    const observation={stage,session,pid:x.pid,serial,action,input:hash(input),status,output:hash(output),bytes:output.length};
    operations.push({...observation,role,custodian:process.pid});
    return route(role,{kind:'response',observation,data:output.toString('base64')});
  }
  if(msg.kind==='held'){
    assert(role==='consumer' && !accepting && operations.at(-1).status==='held_intake');
    holding=true;
    return {kind:'held',stage,sha:msg.sha};
  }
  assert(msg.kind==='done' && msg.pid===actors[role]);
  if(role==='issuer'){
    handoff=msg.result;
    assert(hash(Buffer.from(handoff.envelope,'base64'))===handoff.handoff);
    assert(operations[0].status==='wrapped' && operations[0].output===handoff.handoff && operations[0].input===handoff.input);
    active='consumer';
    return route(active,{kind:'stage',stage,session,envelope:handoff.envelope});
  }
  const done=msg.result;
  assert(accepting && operations.at(-1).status==='accepted');
  assert(done.received===handoff.handoff && done.accepted===handoff.input && done.issuer_source===handoff.source);
  const audit={stage,session,actors,cipher,runtime,operations,done};
  prior=handoff.handoff;active=null;
  return {kind:'complete',stage,session,accepted:done.accepted,audit,install};
}
const rl=readline.createInterface({input:process.stdin});
rl.on('line',line=>{
  try{assert(line.length<32768);emit(exchange(JSON.parse(line)));}
  catch{emit({kind:'error',stage});process.exitCode=1;closing=true;}
  if(closing){rl.close();process.stdin.pause();}
});
rl.on('close',()=>{if(!closing)process.exitCode=1;});
emit({kind:'ready',session,runtime,files});
