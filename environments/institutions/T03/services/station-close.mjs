export function process(input, parents) {
  return {...parents["usage-match"],bindingEntries:Object.keys(parents["binding-history"].atEntry).length};
}
