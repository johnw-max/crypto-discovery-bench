export function process(input, parents) {
  const station=parents["line-plan"],r=parents["tool-identity"];
  return {lot:station.lot,sameScope:r.eligibility,arrival:r.reconnected,invalid:!r.intact};
}
