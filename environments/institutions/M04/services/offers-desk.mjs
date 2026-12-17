export function process(input, parents) {
  return { slot: input.context.slot, minimum: input.context.minimum,
    offers: input.context.offers.filter(row => row.slot === input.context.slot && row.receipt) };
}
