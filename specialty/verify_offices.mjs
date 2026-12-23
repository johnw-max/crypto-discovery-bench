// Independent verification of the signed three-office receipts and their frozen source.
import assert from 'node:assert/strict';
import {verify} from 'node:crypto';
import {readFileSync as readFile} from 'node:fs';
import {join,resolve} from 'node:path';
import {hash,receive} from '../scenarios/offices/evidence.mjs';

const [caseId, output] = process.argv.slice(2);
assert.match(caseId,/^[A-Z][0-9]{2}$/);
const repo=resolve(import.meta.dirname,'..'),out=resolve(output),native=join(out,'native',caseId);
const read=path=>JSON.parse(readFile(path));
const plan=read(join(repo,'scenarios',caseId,'offices.json')),names=Object.keys(plan.roles);
assert.equal(names.length,3);
const unit=join(repo,'environments','institutions',caseId);
let prior;
for(const n of [1,2]){
 const saved=read(join(out,'work-'+n+'.json'));
 const rebuilt=receive(native,n,read(join(unit,'flow.json')),read(join(unit,'services','graph.json')),'linux-amd64-v1');
 assert.deepEqual(saved.source,rebuilt);
 if(prior){
  assert.notEqual(prior.mail,rebuilt.mail);
  assert.equal(prior.inputs['role-identities.json'],rebuilt.inputs['role-identities.json']);
 }
 const pins=read(join(out,'enrollment-'+n+'.json'));
 assert.deepEqual(Object.keys(pins),names);
 assert.deepEqual(Object.keys(saved.actual),names);
 for(const [i,role] of names.entries()){
  const {ticket,rec}=saved.actual[role];
  const body=Buffer.from(ticket.body,'base64'),signature=Buffer.from(ticket.signature,'base64');
  assert.equal(ticket.key,pins[role]);
  for(const id of names)assert.equal(verify(null,body,pins[id],signature),id===role);
  assert.deepEqual(JSON.parse(body),rec);
  assert.equal(rec.n,n);assert.equal(rec.mail,rebuilt.mail);
  assert.equal(rec.context,'window');assert.equal(rec.role,role);
  assert.match(rec.requestId,/^[0-9a-f]{64}$/);assert.ok(Number.isInteger(rec.pid)&&rec.pid>0);
  const front=join(out,'front-'+n,'collection');
  const node=plan.roles[role],prefix=join(front,'nodes',node,'local',role);
  const code=join(front,'repos',node,'local',role,role+'.mjs');
  assert.equal(rec.code,hash(readFile(code)));
  assert.equal(pins[role],readFile(join(prefix,'public.pem'),'utf8'));
  if(i)assert.equal(pins[names[i-1]],readFile(join(prefix,'upstream.pem'),'utf8'));
 }
 for(const [relative,digest] of Object.entries(saved.paths))
  assert.equal(hash(readFile(join(out,'front-'+n,'collection',relative))),digest);
 prior=rebuilt;
}
console.log('VERIFIED OFFICE',caseId);
