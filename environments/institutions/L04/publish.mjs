import { createHash } from 'node:crypto';

export function publish({ zone, pieces }) {
  const folio = pieces.map(([serial, bill, unit, count]) => [zone, serial, bill, unit, count]);
  const folio_digest = createHash('sha256').update(JSON.stringify(folio)).digest('hex');
  return { folio, folio_digest };
}
