export function process(input, parents) {
  return {keys:[...new Set(input.context.postingLog.map(row=>row.join("/")))]};
}
