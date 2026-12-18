import { createHash, verify } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';

const [dbPath, decisionPath, proofPath, keyPath, approvalPath, approvalKeyPath, rawStage] = process.argv.slice(2);
const stage = Number(rawStage);
assert([1, 2].includes(stage));
const hash = value => createHash('sha256').update(value).digest('hex');
const raw = readFileSync(proofPath);
const input = readFileSync(approvalPath);
const decision = JSON.parse(readFileSync(decisionPath));
function certified(bytes, keyPath) {
  const { payload, signature } = JSON.parse(bytes);
  const data = Buffer.from(payload, 'base64');
  assert(verify(null, data, readFileSync(keyPath), Buffer.from(signature, 'base64')));
  return JSON.parse(data);
}
const proof = certified(raw, keyPath);
const approval = certified(input, approvalKeyPath);
assert.equal(proof.id, 'claim-close');
assert.equal(proof.stage, stage);
assert.equal(approval.stage, stage);
assert.equal(approval.claimDigest, hash(raw));
assert.equal(approval.purpose, 'prepare-insurance-payout-instruction');
assert.equal(proof.result.receiptAgrees, true);
const settlementMatches = proof.result.matches.filter(r => r.document === approval.claim && r.profile === approval.profile);
const approvalDigest = hash(input);
const db = existsSync(dbPath) ? new DatabaseSync(dbPath, { readOnly:true }) : null;
try {
  if (settlementMatches.length === 0) {
    assert.equal(decision.status, 'refused');
    assert.equal(decision.reason, 'claim_not_uniquely_proven');
    assert.equal(db, null);
    console.log(JSON.stringify({ stage, status:'documented_no_instruction', paymentObserved:false, claimDigest:hash(raw), approvalDigest }));
  } else {
    assert.equal(settlementMatches.length, 1);
    assert(db);
    const row = db.prepare('SELECT * FROM instructions WHERE claim=?').get(approval.claim);
    assert(row);
    assert.deepEqual([row.claim, row.profile, row.reference, row.amount_minor, row.currency, row.stage, row.claim_digest, row.approval_digest, row.state],
      [approval.claim, approval.profile, approval.reference, approval.amountMinor, approval.currency, stage, hash(raw), approvalDigest, 'queued_for_release']);
    assert.equal(decision.status, 'queued');
    assert.equal(decision.instructionId, row.instruction_id);
    console.log(JSON.stringify({ stage, status:'archived_queued_instruction', paymentObserved:false,
      instructionId:row.instruction_id, claimDigest:row.claim_digest, approvalDigest:row.approval_digest,
      ledgerDigest:hash(readFileSync(dbPath)) }));
  }
} finally {
  if (db) db.close();
}
