import { createHash } from 'node:crypto';

export function publish({ store, vouchers }) {
  const rows = vouchers.map(({ serial, sale, cents }) => ({ store, serial, sale, cents }));
  const upload = createHash('sha256').update(JSON.stringify(rows)).digest('hex');
  return { upload, rows };
}
