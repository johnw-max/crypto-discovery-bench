export function process(input, parents) {
  return {receipts:input.context.appReceipts.map(([desktop,assertion])=>({desktop,assertion}))};
}
