import { createHash } from 'node:crypto';

export function publish(input) {
  const postings = input.lines.map(([merchant, amount]) => ({ merchant, amount }));
  const page = { batch: input.batch, postings };
  const fingerprint = createHash('sha256').update(JSON.stringify(page)).digest('hex');
  return { ...page, fingerprint };
}
