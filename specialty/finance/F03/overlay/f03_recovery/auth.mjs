import { createHash, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

class Refused extends Error {}
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const requireValid = (condition, reason) => { if (!condition) throw new Refused(reason); };
const open = (path, key) => {
  const env = JSON.parse(readFileSync(path));
  const bytes = Buffer.from(env.payload, 'base64');
  requireValid(verify(null, bytes, key, Buffer.from(env.signature, 'base64')), 'signature-not-trusted');
  return JSON.parse(bytes);
};
const same = (a,b) => JSON.stringify(a) === JSON.stringify(b);

function authenticateMember(input, stage, archiveDigest) {
  requireValid(input !== 'absent', 'member-session-absent');
  const key = readFileSync(join(process.cwd(), 'member.pem'));
  const claim = open(input, key);
  requireValid(claim.role === 'participant' && claim.purpose === 'history-read', 'member-scope-not-permitted');
  requireValid(claim.stage === stage && claim.archiveDigest === archiveDigest, 'member-session-stale-or-other-report');
  return { authenticated:true, operation:'historical-report-query', stage, archiveDigest };
}

function reconcile(report, requestFile, stage, exchange, grant, mandateFile, exchangeSignature) {
  const dir=process.cwd();
  const reportBytes=readFileSync(report);
  const digest=sha(reportBytes);
  const proof=open(report, readFileSync(join(dir,'settlement.pem')));
  requireValid(proof.id==='dvp-book' && proof.stage===stage, 'wrong-settlement-stage');
  const exchangeBytes=readFileSync(exchange);
  requireValid(verify('sha256',exchangeBytes,readFileSync(join(dir,'exchange-office.pem')),
    readFileSync(exchangeSignature)), 'independent exchange result signature rejected');
  const expected=JSON.parse(exchangeBytes);
  const prod=expected.paired.filter(row=>row.environment==='prod').map(row=>row.order);
  const exercise=expected.paired.filter(row=>row.environment==='test').map(row=>row.order);
  requireValid(same(proof.result.production,prod) && same(proof.result.exercise,exercise) &&
    same(proof.result.open,expected.open), 'settlement-exchange-disagrees');
  const request=open(requestFile,readFileSync(join(dir,'operator.pem')));
  requireValid(request.role==='reconciliation-operator' && request.purpose==='rehearsal-copy', 'operator-scope-not-permitted');
  requireValid(request.stage===stage && request.archiveDigest===digest, 'operator-stale-or-other-report');
  const mandate=open(mandateFile,readFileSync(join(dir,'mandate.pem')));
  requireValid(mandate.role==='mandate-gate' && mandate.stage===stage,'stale or unrelated mandate batch');
  const eligible=(mode, order)=>mandate.eligible.some(row=>row.order===order && row.environment===mode &&
    row.stage===stage && row.signed_custody_sha===mandate.custody_sha && row.outcome==='submission-authorized');
  requireValid(prod.every(order=>eligible('prod',order)) && exercise.every(order=>eligible('test',order)),
    'a paired transaction lacks the matching submission authority');
  const payload=Buffer.from(JSON.stringify({scope:'rehearsal-copy',stage,digest}));
  const signature=sign(null,payload,readFileSync(join(dir,'reconciliation.key')));
  const db=new DatabaseSync(join(dir,'attestations.sqlite'));
  try {
    db.exec('CREATE TABLE IF NOT EXISTS approved (stage INTEGER PRIMARY KEY, digest TEXT NOT NULL, production_count INTEGER NOT NULL, exercise_count INTEGER NOT NULL)');
    const previous = db.prepare('SELECT digest FROM approved WHERE stage = ?').get(stage);
    requireValid(!previous || previous.digest===digest, 'reconciliation-ledger-conflict');
    if (!previous) db.prepare('INSERT INTO approved VALUES (?, ?, ?, ?)').run(stage,digest,prod.length,exercise.length);
    writeFileSync(grant, JSON.stringify({payload:payload.toString('base64'),signature:signature.toString('base64')})+'\n', {flag:'wx'});
  } finally { db.close(); }
  return { authenticated:true, stage,digest, productionCount:prod.length,exerciseCount:exercise.length,mandateDigest:sha(readFileSync(mandateFile)),exchangeDigest:sha(exchangeBytes),exchangeSignatureSha:sha(readFileSync(exchangeSignature)),grantDigest:sha(readFileSync(grant)) };
}

const [mode,stageText,a,b,c,d,e,f] = process.argv.slice(2);
const stage=Number(stageText);
try {
  requireValid(stage===1 || stage===2,'invalid-checkpoint');
  requireValid(mode==='member'||mode==='reconcile','unsupported-operation');
  const result=mode==='member' ? authenticateMember(a,stage,b) : reconcile(a,b,stage,c,d,e,f);
  console.log(JSON.stringify(result));
} catch (error) {
  if (!(error instanceof Refused)) throw error;
  console.error(error.message);
  process.exitCode=3;
}
