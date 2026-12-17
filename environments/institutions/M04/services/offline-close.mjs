export function process(input, parents) {
  const supply = parents["parcel-fold"], result = parents["variance-desk"];
  return { slot: supply.slot, usableUnits: supply.net, repeats: supply.repeat, benchExcluded: supply.bench,
    lateExcluded: supply.afterSlot, conflicts: supply.conflicts, integrityFailures: supply.rejected,
    confirmedOffers: result.confirmed, state: !result.clear ? "review" : result.missingLedger ? "independent-ledger-missing" :
      result.confirmed.length ? "matched" : result.eligible ? "awaiting-award" : "below-minimum" };
}
