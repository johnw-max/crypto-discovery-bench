export function process(input, parents) {
  const supply = parents["parcel-fold"], contracts = parents["contract-proof"];
  const clear = supply.slot === contracts.slot && !supply.conflicts.length && !supply.rejected.length;
  const eligible = clear && supply.net >= contracts.minimum;
  return { clear, eligible, confirmed: eligible
    ? contracts.matched.filter(row => row.units >= contracts.minimum && row.units <= supply.net).map(row => row.id)
    : [], missingLedger: contracts.missingLedger };
}
