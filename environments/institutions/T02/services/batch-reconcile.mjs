export function process(input, parents) {
  return {rows:parents["amount-check"].rows,unsettled:parents["unsettled-book"].balances};
}
