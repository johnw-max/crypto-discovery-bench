import { createHash } from 'node:crypto';

export function publish(input) {
  const receipts = input.cashEntries.map(row => {
    if (!Number.isSafeInteger(row.amount) || row.amount < 0 ||
        !Number.isSafeInteger(row.units) || row.units <= 0 ||
        !['final', 'accepted'].includes(row.state)) {
      throw new Error('Invalid cash journal entry');
    }
    const entry = { ...row, account: String(row.account) };
    // Create a cash receipt index entry.
    entry.receiptIndex = createHash('sha256').update(JSON.stringify([
      row.order, row.day, row.environment, entry.account, row.currency, row.units,
      row.amount, row.time, row.state, row.ref ?? null,
    ])).digest('hex');
    return entry;
  });
  return { receipts: receipts.sort((left, right) => left.time.localeCompare(right.time)) };
}
