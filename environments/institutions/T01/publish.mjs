import { createHash } from 'node:crypto';

export function publish({ policyByRegion, links }) {
  const policyNotice = {};
  for (const [session, region, opened, agreement] of links) {
    const policy = policyByRegion[region];
    if (!policy) continue;
    const revision = createHash('sha256').update(JSON.stringify([region, policy])).digest('hex');
    policyNotice[session] = { region, policy, revision, opened, agreement };
  }
  return { policyNotice };
}
