/** Detached registry signatures concern one version in one processing zone. */
import {verify,createPublicKey} from 'node:crypto';
export function verifyStamp(row,report,signature,publicPem) {
  const fields=['source','at','batch','digest','version','scope','authority','state'];
  if (!fields.every(k=>typeof row[k]==='string' && !row[k].includes('|'))) throw Error('invalid registry field');
  if (!['batch','version','digest','scope'].every(k=>row[k]===report[k])) return false;
  const message=Buffer.from(fields.map(k=>row[k]).join('|'),'utf8');
  return verify('sha256',message,createPublicKey(publicPem),signature);
}
