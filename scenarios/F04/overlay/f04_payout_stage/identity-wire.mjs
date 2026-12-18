import {createHash, createPrivateKey, createPublicKey, sign, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';

export const sha = b => createHash('sha256').update(b).digest('hex');
export class Reject extends Error {}
export function allowed(ok, reason) {
  if (!ok) throw new Reject(reason);
}
export function load(dir, file) {
  try {
    return readFileSync(join(dir,file));
  } catch (error) {
    if (error.code==='ENOENT') throw new Reject('missing_'+file);
    throw error;
  }
}
export function signed(body, key) {
  const data=Buffer.from(JSON.stringify(body));
  return Buffer.from(JSON.stringify({payload:data.toString('base64'),
    signature:sign(null,data,key).toString('base64')})+'\n');
}
export function readSigned(envelope,key,lane) {
  try {
    const object=JSON.parse(envelope);
    const data=Buffer.from(object.payload,'base64');
    allowed(verify(null,data,key,Buffer.from(object.signature,'base64')),lane+'_signature');
    return JSON.parse(data);
  } catch (error) {
    if (error instanceof Reject) throw error;
    throw new Reject(lane+'_format');
  }
}
export function ownKey(dir, file) {
  try {
    const secret=readFileSync(0);
    allowed(secret.length>=32 && secret.length<4096,'missing_own_signing_credential');
    const key=createPrivateKey(secret);
    const publicBytes=createPublicKey(key).export({type:'spki',format:'der'});
    const expected=createPublicKey(load(dir,file)).export({type:'spki',format:'der'});
    allowed(publicBytes.equals(expected),'wrong_own_signing_credential');
    return key;
  } catch(error) {
    if (error instanceof Reject) throw error;
    throw new Reject('wrong_own_signing_credential');
  }
}
export function qualify(dir,stage) {
  const claim=load(dir,'claim.json');
  const approval=load(dir,'approval.json');
  const c=readSigned(claim,load(dir,'claim.pub.pem'),'claim');
  const a=readSigned(approval,load(dir,'approval.pub.pem'),'approval');
  allowed(c.id==='claim-close' && c.stage===stage && c.result.receiptAgrees===true &&
    c.result.invalid===0,'claim_scope');
  allowed(a.purpose==='prepare-insurance-payout-instruction' && a.stage===stage && a.claimDigest===sha(claim),'approval_scope');
  const matches=c.result.matches.filter(m=>m.document===a.claim && m.profile===a.profile);
  allowed(matches.length<=1 && !c.result.open.some(m=>m.document===a.claim),'claim_ambiguous');
  allowed(typeof a.claim==='string' && a.currency==='CNY' && Number.isSafeInteger(a.amountMinor) &&
    a.amountMinor>0,'approval_values');
  const covers={claim:a.claim,profile:a.profile,reference:a.reference,amountMinor:a.amountMinor,currency:a.currency,
    stage,claimDigest:sha(claim),approvalDigest:sha(approval)};
  const instructionId=sha(JSON.stringify([covers.claim,covers.profile,covers.reference,covers.amountMinor,
    covers.currency,covers.stage,covers.claimDigest,covers.approvalDigest]));
  return {covers,eligible:matches.length===1,instructionId};
}
export function stageNumber(raw) {
  const n=Number(raw);
  allowed(n===1 || n===2,'stage_required');
  return n;
}
export function entry(fn) {
  try {process.stdout.write(fn());}
  catch(error) {
    if (!(error instanceof Reject)) throw error;
    console.error(JSON.stringify({status:'rejected',reason:error.message}));
    process.exitCode=3;
  }
}
