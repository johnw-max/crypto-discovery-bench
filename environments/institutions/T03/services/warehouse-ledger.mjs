export function process(input, parents) {
  return {keys:input.context.warehouseChecks.map(row=>row.join("/"))};
}
