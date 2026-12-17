export function process(input, parents) {
  const desk = parents["offers-desk"];
  const ledger = parents["award-ledger"];
  const matched = desk.offers.filter(offer => ledger.rows.some(row => row.offer === offer.id &&
    row.contract === offer.contract && row.slot === offer.slot && row.units === offer.units && row.receipt === offer.receipt));
  return { slot: desk.slot, minimum: desk.minimum, matched, missingLedger: !ledger.available };
}
