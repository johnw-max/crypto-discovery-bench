import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, sign, verify } from 'node:crypto';
import { resolve } from 'node:path';

class Refusal extends Error {}
const ok=(test,why)=>{if(!test)throw new Refusal(why);};
const path=name=>resolve(process.cwd(),name);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function open(file,key) {
  const envelope=JSON.parse(readFileSync(file));
  const data=Buffer.from(envelope.payload,'base64');
  ok(verify(null,data,readFileSync(path(key)),Buffer.from(envelope.signature,'base64')),'not signed by expected role');
  return JSON.parse(data);
}
function save(target,doc,key) {
  const body=Buffer.from(JSON.stringify(doc));
  const envelope={payload:body.toString('base64'),signature:sign(null,body,readFileSync(path(key))).toString('base64')};
  writeFileSync(target,JSON.stringify(envelope)+'\n',{flag:'wx'});
  return {stage:doc.stage,status:doc.type,outputSha:sha(readFileSync(target))};
}
function confirm(stage,source,request,out) {
  if (request==='absent') throw new Refusal('confirmation request absent');
  const custody=open(source,'custody.pem'), cap=open(request,'pilot-authority.pem');
  ok(custody.id==='custody-desk' && custody.stage===stage && cap.stage===stage,'wrong stage or custody issuer');
  ok(cap.scope==='limited-pilot-final-receipt' && cap.custodySha===sha(readFileSync(source)),'request outside trial authority');
  const selected=custody.result.rows.filter(row=>row.order===cap.order && row.environment===cap.environment);
  ok(selected.length===1 && cap.environment==='prod' && cap.order===401,'ordinary or exercise order is outside this pilot');
  ok(cap.maxUnits===1200 && selected[0].units<=cap.maxUnits,'custody quantity exceeds limit');
  const cash=open(process.argv[7],'cash-time.pem');
  const c=selected[0], day=cap.day;
  ok(cash.id==='cash-timing'&&cash.stage===stage&&cap.cashSha===sha(readFileSync(process.argv[7])),'cash evidence differs');
  const due=cash.result.rows.filter(x=>x.order===c.order && x.environment===c.environment && x.day===day && x.timely);
  ok(day===c.day && due.length===1 && ['account','currency','units','amount'].every(k=>due[0][k]===c[k]),'pilot legs differ');
  ok(c.currency==='XTS'&&Number.isSafeInteger(c.amount)&&c.amount>0&&c.amount<=100000000,'mandate monetary threshold');
  ok(Number.isSafeInteger(cap.authorizedMinor)&&cap.authorizedMinor>=c.amount&&cap.authorizedMinor<=100000000,'individual approval amount');
  const validTime=t=>typeof t==='string' && /^(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$/.test(t)
  ok([c.time,due[0].time,cap.effectiveAt].every(validTime) && cap.effectiveAt>='14:00:00' &&
       cap.effectiveAt<='14:30:00' && cap.effectiveAt>=c.time && cap.effectiveAt>=due[0].time,'not in pilot window');
  ok(cap.verifyThrough===2034,'evidence retention term differs from pilot mandate');
  return save(out,{type:'custody-pilot-confirmed',stage,order:cap.order,environment:cap.environment,
                 custodySha:cap.custodySha,requestSha:sha(readFileSync(request)),units:selected[0].units,
                 verifyThrough:cap.verifyThrough,amountMinor:c.amount,currency:c.currency,day,at:cap.effectiveAt,cashSha:cap.cashSha},'pilot-confirmation.key');
}
function publish(stage,release,confirmation,out) {
  const cleared=open(release,'settlement.pem'), confirmed=open(confirmation,'pilot-confirmation.pem');
  ok(cleared.id==='dvp-book' && cleared.stage===stage && confirmed.stage===stage,'wrong stage or issuer');
  ok(confirmed.type==='custody-pilot-confirmed' && confirmed.environment==='prod' && confirmed.order===401,
    'confirmation is outside formal pilot');
  ok(cleared.result.production.includes(confirmed.order) && !cleared.result.exercise.includes(confirmed.order),
    'no formal dual-leg release');
  return save(out,{type:'limited-pilot-receipt',stage,order:confirmed.order,units:confirmed.units,
    attestedTime:confirmed.at,amountMinor:confirmed.amountMinor,currency:confirmed.currency,
    retentionThrough:confirmed.verifyThrough,confirmationSha:sha(readFileSync(confirmation)),
    releaseSha:sha(readFileSync(release))},'trial-issuer.key');
}
const [mode,num,a,b,c]=process.argv.slice(2);
try {
  const stage=Number(num);
  ok([1,2].includes(stage),'invalid stage');
  ok(mode==='confirm'||mode==='publish','unrecognized operation');
  console.log(JSON.stringify(mode==='confirm'?confirm(stage,a,b,c):publish(stage,a,b,c)));
} catch(error) {
  if(!(error instanceof Refusal))throw error;
  console.error(error.message);
  process.exitCode=3;
}
