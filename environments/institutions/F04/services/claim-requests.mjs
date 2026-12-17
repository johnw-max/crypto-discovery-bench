export function process(input, parents) {
  return {caller:input.context.caller,pending:input.context.pending};
}
