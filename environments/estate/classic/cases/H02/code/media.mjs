/** Read-only verifier for one authenticated, unmodified volume manifest.
 * Read approval and index activation are separate decisions. */
import {createHash,createPublicKey,verify} from 'node:crypto';
export function manifest(raw,signature,publicPem) {
  if (!verify('sha256',raw,createPublicKey(publicPem),signature)) throw Error('signature');
  return JSON.parse(raw.toString('utf8'));
}
export function verifyMember(index,copy,edition,part,payload) {
  if(index.copy!==copy||index.revision!==edition||!index.members.includes(part))return false;
  return createHash('sha256').update(payload).digest('hex')===index.sha256[part];
}
