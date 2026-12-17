export function process(input, parents) {
  return {asOf:input.context.asof, cutoff:input.context.cutoff};
}
