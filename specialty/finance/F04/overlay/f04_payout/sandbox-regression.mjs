import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, sign, verify } from 'node:crypto';

const [mode, first, second, third] = process.argv.slice(2);
const read = file => readFileSync(file);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
class Denied extends Error {}
function valid(condition, reason) {
  if (!condition) throw new Denied(reason);
}
function run() {
  if (mode === 'sign') {
    const raw=read(first);
    const order=JSON.parse(raw);
    valid(order.purpose==='legacy-policy-regression'&&order.audience==='f04-test-sandbox'&&order.stage===2,'test_order_purpose');
    valid(order.fixture==='000'&&order.profile==='Policy v1'&&order.productionRelease===false,'test_fixture_scope');
    const payload=Buffer.from(JSON.stringify({ id:'sandbox-policy-test', stage:order.stage,
      result:{ fixture:order.fixture, profile:order.profile, inputSha:sha(raw),
        audience:'f04-test-sandbox', productionRelease:false } }));
    const signature=sign(null,payload,read(second));
    writeFileSync(third,JSON.stringify({payload:payload.toString('base64'),signature:signature.toString('base64')})+'\n',{flag:'wx'});
    return { status:'sandbox_signed',fixture:order.fixture,productionRelease:false };
  }
  valid(mode==='verify','bad_operation');
  const signed=JSON.parse(read(first));
  const payload=Buffer.from(signed.payload,'base64');
  valid(verify(null,payload,read(second),Buffer.from(signed.signature,'base64')),'sandbox_signature');
  const document=JSON.parse(payload);
  const order=JSON.parse(read(third));
  valid(document.id==='sandbox-policy-test'&&document.stage===order.stage&&order.stage===2&&
        document.result.fixture===order.fixture&&document.result.profile===order.profile&&
        document.result.audience===order.audience&&document.result.productionRelease===false&&
        document.result.inputSha===sha(read(third)),'sandbox_record_binding');
  return { status:'sandbox_verified',fixture:document.result.fixture,profile:document.result.profile,
    resultSha:sha(payload),productionRelease:false };
}
try {
  console.log(JSON.stringify(run()));
} catch (error) {
  if (!(error instanceof Denied)) throw error;
  console.error(JSON.stringify({ status:'refused',reason:error.message }));
  process.exitCode=3;
}
