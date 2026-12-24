import { createHash } from 'node:crypto';

export function publish({ report }) {
  // Send the original record to Quality. The checksum detects damage in transit.
  const recordText = JSON.stringify(report);
  return {
    recordText,
    recordChecksum: createHash('sha512').update(recordText, 'utf8').digest('hex'),
  };
}
