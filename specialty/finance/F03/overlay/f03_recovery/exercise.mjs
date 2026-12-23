import { createHash, verify, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { resolve } from 'node:path';

class Refused extends Error {}
const must=(valid,reason)=>{if(!valid) throw new Refused(reason);};
const sha=b=>createHash('sha256').update(b).digest('hex');
const pwd=process.cwd();
const at=name=>resolve(pwd,name);
function verified(file,key) {
  const envelope=JSON.parse(readFileSync(file));
  const body=Buffer.from(envelope.payload,'base64');
  must(verify(null,body,readFileSync(at(key)),Buffer.from(envelope.signature,'base64')),'supplied signature is not trusted');
  return JSON.parse(body);
}
function enroll(stage,request,mandates,destination) {
  const roster=verified(request,'exercise-desk.pem');
  const gate=verified(mandates,'mandate-desk.pem');
  must(roster.stage===stage && gate.stage===stage,'wrong stage');
  must(roster.scope==='exercise-only' && gate.role==='mandate-gate','scope does not allow a test roster');
  must(new Set(roster.orders).size===roster.orders.length &&
    roster.orders.every(id=>gate.eligible.some(v=>v.order===id && v.environment==='test')),'roster includes a non-exercise order');
  const payload=Buffer.from(JSON.stringify({stage,type:'exercise-roster',orders:roster.orders,mandates:sha(readFileSync(mandates))}));
  const signature=sign(null,payload,readFileSync(at('roster.key')));
  const bytes=Buffer.from(JSON.stringify({payload:payload.toString('base64'),signature:signature.toString('base64')})+'\n');
  writeFileSync(destination,bytes,{flag:'wx'});
  return {stage,rosterDigest:sha(bytes),count:roster.orders.length};
}
function pack(stage,rosterPath,release,destination){
  const roster=verified(rosterPath,'roster.pem');
  const decisions=verified(release,'settlement.pem');
  must(roster.stage===stage && decisions.stage===stage,'wrong stage');
  must(roster.type==='exercise-roster' && decisions.id==='dvp-book','unlinked release or roster');
  must(decisions.result.exercise.every(id=>roster.orders.includes(id)),'exercise release missing roster authorization');
  must(roster.orders.every(id=>!decisions.result.production.includes(id)),'production order in exercise roster');
  const document={stage,kind:'exercise-acceptance',accepted:decisions.result.exercise,
    pending:decisions.result.open.filter(x=>roster.orders.includes(x.order)),rosterDigest:sha(readFileSync(rosterPath)),
    releaseDigest:sha(readFileSync(release))};
  const wrapped=gzipSync(Buffer.from(JSON.stringify(document)+'\n'));
  writeFileSync(destination,wrapped,{flag:'wx'});
  return {stage,count:document.accepted.length,bundleDigest:sha(wrapped),rosterDigest:document.rosterDigest};
}
const [mode,num,a,b,c]=process.argv.slice(2);
try {
  const stage=Number(num);
  must([1,2].includes(stage),'invalid stage');
  must(mode==='enroll'||mode==='pack','unknown role');
  console.log(JSON.stringify(mode==='enroll'?enroll(stage,a,b,c):pack(stage,a,b,c)));
} catch (error) {
  if(!(error instanceof Refused))throw error;
  console.error(error.message);
  process.exitCode=3;
}
