export function process(input, parents) {
  return {batch:input.context.controlBatch,response:input.context.responseNumber};
}
