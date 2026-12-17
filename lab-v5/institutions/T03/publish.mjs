import { createHash } from 'node:crypto';

export function publish({ actions }) {
  const bindings = new Map();
  const entryJournal = [];
  for (const [at, operation, device, profile] of [...actions].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (operation === 'bind') {
      bindings.set(device, profile);
    } else if (operation === 'entry') {
      const bindingAtEntry = bindings.get(device) ?? null;
      const entryIndex = createHash('sha256').update(JSON.stringify([at, device, profile, bindingAtEntry])).digest('hex');
      entryJournal.push({ at, device, profile, bindingAtEntry, entryIndex });
    }
  }
  return { entryJournal };
}
