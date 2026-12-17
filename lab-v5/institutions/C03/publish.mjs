import { createHash } from 'node:crypto';

export function publish({ published, events }) {
  const assertions = events.map(([issuedAt, audience, assertion, identity]) => ({
    issuedAt, audience, assertion, identity,
    reference: createHash('sha256').update(JSON.stringify([audience, assertion, identity])).digest('hex'),
  }));
  return { published: [...new Set(published)].sort(), assertions };
}
