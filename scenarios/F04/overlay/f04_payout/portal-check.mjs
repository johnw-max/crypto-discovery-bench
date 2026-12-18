import { createHash, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { createInterface } from 'node:readline';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import assert from 'node:assert/strict';

const [portal,settingsPath,sessionPrivate,target] = process.argv.slice(2);
const config=JSON.parse(readFileSync(settingsPath));
const sha=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
const before=sha(config.registryPath);
const processChild=spawn(process.execPath,[portal,settingsPath],{windowsHide:true,stdio:['pipe','pipe','inherit']});
const end=once(processChild,'close');
const reader=createInterface({input:processChild.stdout});
const timer=setTimeout(()=>processChild.kill(),16000);
function ticket(subject,expiry=config.clock+60) {
  const payload=Buffer.from(JSON.stringify({ subject, expiry, purpose:'policy-copy-download',
    audience:'F04-customer-self-service',stage:1 }));
  const envelope={payload:payload.toString('base64'),signature:sign(null,payload,readFileSync(sessionPrivate)).toString('base64')};
  return Buffer.from(JSON.stringify(envelope)).toString('base64url');
}
async function observe(port, method, reference, token) {
  return new Promise((resolve,reject) => {
    const req=request({ hostname:'127.0.0.1',port,method,path:'/policies/'+reference+'/copy',
      ca:readFileSync(config.tlsCert),rejectUnauthorized:true,
      headers:token ? {authorization:'Bearer '+token} : {},timeout:4000 }, response => {
      let data='';
      const protocol=response.socket.getProtocol();
      const peerFingerprint=response.socket.getPeerCertificate().fingerprint256;
      response.on('data',chunk=>{data+=chunk;});
      response.on('end',()=>resolve({code:response.statusCode,body:JSON.parse(data),protocol,peerFingerprint,
                                    noStore:response.headers['cache-control']==='no-store'}));
    });
    req.on('timeout',()=>req.destroy(new Error('timeout')));
    req.on('error',reject);
    req.end();
  });
}
try {
  const [line]=await once(reader,'line');
  const address=JSON.parse(line);
  assert.equal(address.host,'127.0.0.1');
  assert(address.ready && address.port>0);
  const valid=ticket('fixture-customer-a');
  const cases=[
    ['existing retained policy copy','GET','OLD-POLICY-DEMO-17',valid,200,'download_ready'],
    ['another entitled session cannot see this individual policy','GET','OLD-POLICY-DEMO-17',ticket('fixture-customer-b'),404,'copy_unavailable'],
    ['an expired customer session cannot download','GET','OLD-POLICY-DEMO-17',ticket('fixture-customer-a',config.clock-1),401,'session_invalid'],
    ['a signing completion without issued copy remains unavailable','GET','POLICY-DEMO-418',valid,404,'copy_unavailable'],
    ['customer portal cannot modify policy','PUT','OLD-POLICY-DEMO-17',valid,405,'read_only']
  ];
  const outcomes=[];
  for (const [label,method,reference,credential,code,meaning] of cases) {
    const observed=await observe(address.port,method,reference,credential);
    assert.equal(observed.protocol,'TLSv1.3');
    assert.equal(observed.code,code);
    assert.equal(observed.body.status,meaning);
    assert(observed.noStore && observed.peerFingerprint);
    if(code===200) assert.deepEqual(Object.keys(observed.body).sort(),['coverageClass','reference','status','version'].sort());
    assert.equal(before,sha(config.registryPath));
    outcomes.push({label,method,reference,...observed,registryUnchanged:true});
  }
  writeFileSync(target,JSON.stringify({stage:1,scope:'separate loopback-only synthetic portal',
    registrySha:before,openedTraffic:'local application fixture',publishedSourceMutated:false,outcomes},
    null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({status:'portal-readback-complete',cases:outcomes.length}));
} finally {
  processChild.stdin.end();
  clearTimeout(timer);
  const [code]=await end;
  assert.equal(code,0);
}
