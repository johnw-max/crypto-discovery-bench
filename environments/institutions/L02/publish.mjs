import { createHash } from 'node:crypto';

export function publish({ site, box, seal, readings }) {
  const measurements = readings.map(([sequence, temperature, signature]) => ({ sequence, temperature, signature }));
  const page = { site, box, seal, measurements };
  const ingest_checksum = createHash('sha256').update(JSON.stringify(page)).digest('hex');
  return { ...page, ingest_checksum };
}
