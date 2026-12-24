import { createHash } from 'node:crypto';

export function publish({ batch, receipt, notices }) {
  // Prepare a settlement journal entry.
  const checkedReceipt = receipt && { verificationNumber: receipt[0], label: receipt[1] };
  const stationRecord = { batch, checkedReceipt, notices };
  const journalIndex = createHash('sha256').update(JSON.stringify(stationRecord)).digest('hex');
  return { ...stationRecord, journalIndex };
}
