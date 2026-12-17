import { createHash } from 'node:crypto';

export function publish({ issued }) {
  const bills = issued.map(([carrier, bill, edition, manifest]) => {
    const document = [carrier, bill, edition, manifest];
    const index = createHash('sha256').update(JSON.stringify(document)).digest('hex');
    return { carrier, bill, edition, manifest, index };
  });
  return { bills };
}
