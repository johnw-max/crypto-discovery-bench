import { createHash } from 'node:crypto';

export function publish({ archiveEntries }) {
  const transfers = archiveEntries.map(({ product, chain, witness }) => {
    const reference = JSON.stringify([product, chain, witness]);
    const label = createHash('sha256').update(reference, 'utf8').digest('hex');
    return { product, chain, witness, label };
  });
  return { archiveTransfers: transfers };
}
