import { createHash } from 'node:crypto';

export function publish({ rides, watermarks }) {
  return {
    watermarks: { ...watermarks },
    entries: rides.map(([day, line, train, ticket, edition, station, id, book]) => {
      const identity = [day, line, train, ticket, edition, station, id, book];
      const ride_key = createHash('sha256').update(JSON.stringify(identity)).digest('hex');
      return { ticket: [day, line, train, ticket, edition], station, id, book, ride_key };
    }),
  };
}
