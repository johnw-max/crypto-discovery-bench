export function process(input, parents) {
  const cache=parents["desktop-cache"].cache;
  return {missing:parents["issuer-claims"].publications.filter(k=>!cache.includes(k)).sort(),cache};
}
