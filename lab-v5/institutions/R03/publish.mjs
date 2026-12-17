import { createHash } from 'node:crypto';

export function publish({ order, origin_reservation, release }) {
  const move = { order, origin_reservation, release };
  const request_token = createHash('sha256').update(JSON.stringify(move)).digest('hex');
  return { move, request_token };
}
