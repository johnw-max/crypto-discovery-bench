import { createHash } from 'node:crypto';

export function publish({ entries }) {
  const intake = [];
  for (const [batch, cycle, profile, count, channel] of entries) {
    if (!Number.isInteger(cycle) || (count !== null && (!Number.isSafeInteger(count) || count < 0))) {
      throw new Error('Invalid intake header');
    }
    const sourceIndex = createHash('sha256').update(JSON.stringify([channel, cycle, batch, profile, count])).digest('hex');
    intake.push({ batch, cycle, profile, count, channel, sourceIndex });
  }
  return { intake };
}
