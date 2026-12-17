// The checkout sends a receipt idempotency tag, never a payment credential.
import { createHash } from 'node:crypto';

export function checkoutTag(batch, receipt, cohort) {
  if (!['blue', 'green'].includes(cohort)) throw new Error('unknown cohort');
  return createHash('sha256').update([batch, receipt].join('|')).digest('hex');
}
