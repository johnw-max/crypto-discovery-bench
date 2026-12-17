export function process(input, parents) {
  const rows = parents["slot-filter"];
  const references = new Map();
  for (const row of rows.eligible) {
    if (!references.has(row.ref)) references.set(row.ref, new Map());
    references.get(row.ref).set(row.fingerprint, row.units);
  }
  const conflicts = [], unique = [];
  for (const [ref, observations] of references) {
    if (observations.size > 1) conflicts.push(ref);
    else unique.push([...observations.values()][0]);
  }
  return { slot: rows.slot, rejected: rows.rejected, afterSlot: rows.afterSlot, bench: rows.bench,
    repeat: rows.eligible.length - [...references.values()].reduce((count, values) => count + values.size, 0),
    net: unique.reduce((a, b) => a + b, 0), conflicts: conflicts.sort() };
}
