import { createHash } from 'node:crypto';

export function publish({ lane, transfer, session, epoch, target, source_retained }) {
  const offer = { lane, transfer, session, epoch, target };
  const context_reference = createHash('sha256').update(JSON.stringify(offer)).digest('hex');
  return { offer, source_retained, context_reference };
}
