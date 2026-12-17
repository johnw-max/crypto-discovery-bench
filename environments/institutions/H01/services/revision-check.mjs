export function process(_, {reader,roster}) {
  const current = roster.editions[JSON.stringify(reader.scope)] ?? null;
  return {current, requested:reader.revision, sameRevision:current === reader.revision};
}
