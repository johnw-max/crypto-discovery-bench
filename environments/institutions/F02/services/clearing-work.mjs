export function process(input, parents) {
  return {batch:input.context.batch, waits:input.context.wait_for};
}
