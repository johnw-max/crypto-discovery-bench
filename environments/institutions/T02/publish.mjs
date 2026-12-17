import { createHash } from 'node:crypto';

export function publish({ batches }) {
  const notices = batches.map(([batch, contract, currency, amount]) => {
    if (!Number.isSafeInteger(amount) || amount < 0) throw new Error('Invalid CDR batch total');
    const transfer = createHash('sha384').update(JSON.stringify([contract, currency, batch, amount])).digest('hex');
    return { batch, contract, currency, amount, transfer };
  });
  return { notices };
}
