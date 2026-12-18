import { createDecipheriv, createHash, verify } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const [rawStage, packetPath, permitPath, recoveryPublic, archivePublic, docsPublic, keyPath, destination] = process.argv.slice(2);
const stage=Number(rawStage);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
class Refusal extends Error {}
function requireRecovery(ok, reason) {
  if (!ok) throw new Refusal(reason);
}
function signed(data,key,role) {
  try {
    const env=JSON.parse(data);
    const payload=Buffer.from(env.payload,'base64');
    requireRecovery(verify(null,payload,readFileSync(key),Buffer.from(env.signature,'base64')),role+'_signature');
    return JSON.parse(payload);
  } catch (error) {
    if (error instanceof Refusal) throw error;
    throw new Refusal(role+'_format');
  }
}
function restore() {
  requireRecovery(existsSync(permitPath),'missing_restore_order');
  const request=signed(readFileSync(permitPath),recoveryPublic,'restore_order');
  requireRecovery(request.purpose==='read-only-legacy-insurance-recovery' && request.stage===stage && request.task==='031','restore_order_scope');
  const raw=readFileSync(packetPath);
  requireRecovery(request.archiveSha===sha(raw),'archive_binding');
  const box=signed(raw,archivePublic,'archive');
  requireRecovery(box.header.task==='031' && box.header.format==='legacy-v1' &&
    box.header.algorithm==='AES-256-GCM','archive_scope');
  const key=readFileSync(keyPath);
  requireRecovery(key.length===32 && sha(key)===box.header.keyId,'recovery_key');
  const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(box.nonce,'base64'));
  decipher.setAAD(Buffer.from(JSON.stringify(box.header)));
  decipher.setAuthTag(Buffer.from(box.tag,'base64'));
  let plain;
  try {
    plain=Buffer.concat([decipher.update(Buffer.from(box.ciphertext,'base64')),decipher.final()]);
  } catch {
    throw new Refusal('archive_integrity');
  }
  const docs=signed(plain,docsPublic,'retained_documents');
  requireRecovery(docs.kind==='legacy-insurance-documents' && docs.task==='031' &&
    docs.entries.length===2 && docs.entries.some(d=>d.schema==='original-policy-v1' && d.role==='s01') &&
    docs.entries.some(d=>d.schema==='original-payment-receipt-v1' && d.role==='s03'),'document_scope');
  const observed={ stage, task:request.task, format:box.header.format, purpose:request.purpose,
    archiveSha:sha(raw), recoveredDocs:docs.entries, restoredPayloadSha:sha(plain), livePolicyWrites:0, paymentObserved:false };
  const encoded=Buffer.from(JSON.stringify(observed)+'\n');
  if (existsSync(destination)) {
    requireRecovery(encoded.equals(readFileSync(destination)),'restore_conflict');
    return { status:'already_restored', ...observed };
  }
  writeFileSync(destination,encoded,{flag:'wx'});
  return { status:'restored_read_only', ...observed };
}
try {
  console.log(JSON.stringify(restore()));
} catch (error) {
  if (!(error instanceof Refusal)) throw error;
  console.error(JSON.stringify({ status:'refused', stage, reason:error.message }));
  process.exitCode=3;
}
