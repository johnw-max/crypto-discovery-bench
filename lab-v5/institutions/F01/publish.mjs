import { createHash } from 'node:crypto';

export function publish({ batch, receipt, notices }) {
  // 站内回单的核验号与给报送岗的清算应答分开编目。
  const checkedReceipt = receipt && { verificationNumber: receipt[0], label: receipt[1] };
  const stationRecord = { batch, checkedReceipt, notices };
  const journalIndex = createHash('sha256').update(JSON.stringify(stationRecord)).digest('hex');
  return { ...stationRecord, journalIndex };
}
