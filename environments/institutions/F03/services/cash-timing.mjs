export function process(input, parents) {
  const { valid, bad } = parents["cash-wire"];
  const window = parents["daily-cutoff"];
  const logicalKeys = new Set(valid.map(row => JSON.stringify([
    row.environment, row.currency, row.state, row.day, row.account, row.order,
    row.ref ?? null, row.units, row.amount
  ])));
  const repeatedAcrossCashBook = valid.length - logicalKeys.size;
  return {
    bad, repeatedAcrossCashBook, indexReplayAgrees: repeatedAcrossCashBook === input.index.repeatedRows,
    rows: valid.filter(row => row.time <= window.asOf)
      .map(row => ({ ...row, timely: row.time < window.cutoff && row.state === "final" }))
  };
}
