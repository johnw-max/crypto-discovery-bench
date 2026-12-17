import { createHash } from 'node:crypto';

export function publish({ events }) {
  const receipts = events.map(({ id, channel, queue, received, verified_at }) => {
    const body = { id, channel, queue, received, verified_at };
    const relay_reference = createHash('sha256').update(JSON.stringify(body)).digest('hex');
    return { ...body, relay_reference };
  });
  return { receipts };
}
