import { createHash, verify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const [dbPath, feedPath, feedKey, packetPath, brokerKey, rawPath, binderPath, binderKey, stageArgument] = process.argv.slice(2);
const stage = Number(stageArgument);
const sha = b => createHash('sha256').update(b).digest('hex');
class Hold extends Error {}
function allow(ok, why) {
  if (!ok) throw new Hold(why);
}
function signed(bytes, key, purpose) {
  try {
    const env = JSON.parse(bytes);
    const body = Buffer.from(env.payload, 'base64');
    allow(verify(null, body, readFileSync(key), Buffer.from(env.signature, 'base64')), purpose + '_signature');
    return JSON.parse(body);
  } catch (error) {
    if (error instanceof Hold) throw error;
    throw new Hold(purpose + '_format');
  }
}
function issue() {
  const feedBytes = readFileSync(feedPath);
  const feed = signed(feedBytes, feedKey, 'feed');
  allow(feed.id === 'signing-feed' && feed.stage === stage, 'feed_identity_or_stage');
  const signingCompleted = feed.result.events.filter(x => x.intact &&
    x.profile === 'Policy v2' && x.caller === 's01').length === 1;
  allow(signingCompleted, 'missing_policy_specific_signing');
  allow(existsSync(packetPath) && existsSync(rawPath), 'missing_broker_packet');
  const packetBytes = readFileSync(packetPath);
  const packet = signed(packetBytes, brokerKey, 'broker');
  const rawBytes = readFileSync(rawPath);
  const raw = JSON.parse(rawBytes);
  const fields = ['stage','reference','document','line','currency','coverageMinor','version'];
  allow(raw.kind === 'synthetic-broker-offer' && fields.every(k => raw[k] === packet[k]) && packet.digest === sha(rawBytes), 'broker_delivery_digest');
  allow(packet.kind === 'broker-submission' && packet.stage === stage && /^[0-9]{3}$/.test(packet.document) &&
    packet.currency === 'CNY' && packet.line === 'warehouse-property' && Number.isSafeInteger(packet.version) && packet.version > 0 && Number.isSafeInteger(packet.coverageMinor) &&
    packet.coverageMinor > 0, 'broker_scope');
  const matching = feed.result.events.filter(x => x.intact && x.document === packet.document && x.caller === 's01' && x.profile === 'Policy v2');
  allow(matching.length === 1, 'missing_policy_specific_signing');
  allow(existsSync(binderPath), 'missing_underwriting_binder');
  const binderBytes = readFileSync(binderPath);
  const binder = signed(binderBytes, binderKey, 'underwriting');
  allow(binder.purpose === 'issue-approved-policy' && binder.decision === 'approve', 'underwriting_purpose_or_decision');
  allow(fields.every(k => binder[k] === packet[k]) && binder.packetDigest === sha(packetBytes) &&
    binder.signingFeedDigest === sha(feedBytes), 'underwriting_binding');
  const event = matching[0];
  allow(binder.signingEntry === event.auditIndex && binder.profile === event.profile, 'signing_binding');

  const values = [packet.document,packet.version,packet.reference,packet.coverageMinor,packet.currency,
    stage,sha(packetBytes),sha(binderBytes),sha(feedBytes)];
  const identifier=sha(JSON.stringify(values));
  const db = new DatabaseSync(dbPath);
  try {
    db.exec('BEGIN IMMEDIATE');
    db.exec('CREATE TABLE IF NOT EXISTS policy_versions (issue_id TEXT PRIMARY KEY, document TEXT NOT NULL, version INTEGER NOT NULL, broker_reference TEXT NOT NULL, coverage_minor INTEGER NOT NULL CHECK(coverage_minor > 0), currency TEXT NOT NULL, stage INTEGER NOT NULL, broker_packet_sha TEXT NOT NULL, binder_sha TEXT NOT NULL, signing_feed_sha TEXT NOT NULL, UNIQUE(document, version), UNIQUE(broker_reference))');
    const rows = db.prepare('SELECT issue_id FROM policy_versions WHERE document=? AND version=? OR broker_reference=?').all(packet.document,packet.version,packet.reference);
    allow(rows.length===0 || rows.length===1 && rows[0].issue_id===identifier, 'conflicting_policy_version');
    if (!rows.length) db.prepare('INSERT INTO policy_versions VALUES (?,?,?,?,?,?,?,?,?,?)').run(identifier,...values);
    db.exec('COMMIT');
    return { status:rows.length?'idempotent':'issued_locally', stage, issueId:identifier,
      document:packet.document, version:packet.version, coverageMinor:packet.coverageMinor,
      brokerDigest:sha(packetBytes), binderDigest:sha(binderBytes), feedDigest:sha(feedBytes),
      proofBoundary:'synthetic-policy-ledger-no-external-activation' };
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  } finally {
    db.close();
  }
}
try {
  console.log(JSON.stringify(issue()));
} catch (error) {
  if (!(error instanceof Hold)) throw error;
  console.error(JSON.stringify({ status:'held', stage, reason:error.message }));
  process.exitCode=3;
}
