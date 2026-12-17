export function process(input, parents) {
  const cash = parents["cash-timing"];
  return { ...parents["pair-desk"], open: parents.exceptions.open, integrityFailures: cash.bad,
    repeatedAcrossCashBook: cash.repeatedAcrossCashBook, indexReplayAgrees: cash.indexReplayAgrees };
}
