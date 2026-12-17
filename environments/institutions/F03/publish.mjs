import { createHash } from 'node:crypto';

export function publish(input) {
  const receipts = input.cashEntries.map(row => {
    if (!Number.isSafeInteger(row.amount) || row.amount < 0 ||
        !Number.isSafeInteger(row.units) || row.units <= 0 ||
        !['final', 'accepted'].includes(row.state)) {
      throw new Error('Invalid cash journal entry');
    }
    const entry = { ...row, account: String(row.account) };
    // 把回单时间也纳入索引，保留同一联机回单被重复登记的事实。
    entry.receiptIndex = createHash('sha256').update(JSON.stringify([
      row.order, row.day, row.environment, entry.account, row.currency, row.units,
      row.amount, row.time, row.state, row.ref ?? null,
    ])).digest('hex');
    return entry;
  });
  return { receipts: receipts.sort((left, right) => left.time.localeCompare(right.time)) };
}
