import { createHash, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const [databasePath, evidencePath, claimKeyPath, approvalPath, approvalKeyPath, requestedStage] = process.argv.slice(2);
const stage = Number(requestedStage);
const hash = data => createHash('sha256').update(data).digest('hex');
class Refusal extends Error {}
function requireFact(condition, message) {
  if (!condition) throw new Refusal(message);
}
function signedRecord(bytes, publicKey, purpose) {
  try {
    const envelope = JSON.parse(bytes);
    const payload = Buffer.from(envelope.payload, 'base64');
    const signature = Buffer.from(envelope.signature, 'base64');
    requireFact(verify(null, payload, publicKey, signature), purpose + '_signature');
    return JSON.parse(payload);
  } catch (error) {
    if (error instanceof Refusal) throw error;
    throw new Refusal(purpose + '_envelope');
  }
}
function queueInstruction() {
  const evidence = readFileSync(evidencePath);
  const claimDigest = hash(evidence);
  const approval = readFileSync(approvalPath);
  const grant = signedRecord(approval, readFileSync(approvalKeyPath), 'approval');
  requireFact(grant.purpose === 'prepare-insurance-payout-instruction', 'approval_purpose');
  requireFact(grant.stage === stage && grant.claimDigest === claimDigest, 'approval_stage_or_evidence');
  const proof = signedRecord(evidence, readFileSync(claimKeyPath), 'claim');
  requireFact(proof.id === 'claim-close' && proof.stage === stage, 'claim_role_or_stage');
  requireFact(proof.result?.receiptAgrees === true && proof.result.invalid === 0, 'claim_reconciliation');
  requireFact(typeof grant.claim === 'string' && /^[0-9]{3}$/.test(grant.claim) &&
    typeof grant.profile === 'string' && grant.profile.length > 0 &&
    typeof grant.reference === 'string' && /^[A-Z0-9-]{6,48}$/.test(grant.reference) &&
    Number.isSafeInteger(grant.amountMinor) && grant.amountMinor > 0 &&
    grant.currency === 'CNY', 'approval_terms');
  const matched = proof.result.matches.filter(row => row.document === grant.claim && row.profile === grant.profile);
  requireFact(matched.length === 1, 'claim_not_uniquely_proven');
  const open = proof.result.open;
  requireFact(Array.isArray(open) && !open.some(row => row.document === grant.claim), 'claim_unresolved');
  const approvalDigest = hash(approval);
  const db = new DatabaseSync(databasePath);
  try {
    db.exec('BEGIN IMMEDIATE');
    db.exec('CREATE TABLE IF NOT EXISTS instructions (instruction_id TEXT PRIMARY KEY, claim TEXT NOT NULL UNIQUE, profile TEXT NOT NULL, reference TEXT NOT NULL UNIQUE, amount_minor INTEGER NOT NULL CHECK(amount_minor > 0), currency TEXT NOT NULL, stage INTEGER NOT NULL, claim_digest TEXT NOT NULL, approval_digest TEXT NOT NULL, state TEXT NOT NULL CHECK(state = \'queued_for_release\'))');
    const existing = db.prepare('SELECT * FROM instructions WHERE claim=? OR reference=?').all(grant.claim, grant.reference);
    const values = [grant.claim, grant.profile, grant.reference, grant.amountMinor, grant.currency, stage, claimDigest, approvalDigest];
    const id = hash(JSON.stringify(values));
    if (existing.length !== 0) {
      requireFact(existing.length === 1 && existing[0].instruction_id === id, 'conflicting_instruction');
      db.exec('COMMIT');
      return { status:'idempotent', instructionId:id, claim:grant.claim, state:'queued_for_release', stage, claimDigest, approvalDigest };
    }
    db.prepare('INSERT INTO instructions VALUES (?,?,?,?,?,?,?,?,?,?)').run(id, ...values, 'queued_for_release');
    db.exec('COMMIT');
    return { status:'queued', instructionId:id, claim:grant.claim, state:'queued_for_release', stage, claimDigest, approvalDigest };
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  } finally {
    db.close();
  }
}
try {
  console.log(JSON.stringify(queueInstruction()));
} catch (error) {
  if (!(error instanceof Refusal)) throw error;
  console.error(JSON.stringify({ status:'refused', reason:error.message, stage }));
  process.exitCode = 3;
}
