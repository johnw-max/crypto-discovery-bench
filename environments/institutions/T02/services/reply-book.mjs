export function process(input, parents) {
  return {rows:input.context.counterpartyReplies.map(([batch,contract,currency,state,amount])=>({batch,contract,currency,state,amount}))};
}
