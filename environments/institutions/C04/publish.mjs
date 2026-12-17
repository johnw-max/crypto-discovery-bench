import { createHash } from 'node:crypto';

export function publish({ links, uploads }) {
  const sessions = new Map(links.map(([region, connection, terminal, time, ingress]) =>
    [JSON.stringify([region, connection]), { terminal, time, ingress }]));
  const packages = uploads.map(([region, connection, batch, format]) => ({
    region, connection, batch, format, connectionRecord: sessions.get(JSON.stringify([region, connection])) ?? null,
    transferId: createHash('sha256').update(JSON.stringify([region, connection, batch, format])).digest('hex'),
  }));
  return { packages };
}
