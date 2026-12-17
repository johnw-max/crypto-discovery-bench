import { createHash } from 'node:crypto';

export function publish({ rows }) {
  return { completionFeed: rows.map(([document, caller, profile, algorithm]) => ({
    document, caller, profile, algorithm,
    auditIndex: createHash('sha384').update(JSON.stringify([caller, document, profile, algorithm])).digest('hex'),
  })) };
}
