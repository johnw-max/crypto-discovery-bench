export function process(input, parents) {
  return {events:[...input.source.actions].sort((a,b)=>a[0].localeCompare(b[0]))};
}
