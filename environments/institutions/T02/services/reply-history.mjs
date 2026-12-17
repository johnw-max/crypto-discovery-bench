export function process(input, parents) {
  const index=new Map();
  for(const r of parents["reply-book"].rows){const k=JSON.stringify([r.contract,r.currency,r.batch]);index.set(k,[...(index.get(k)??[]),r]);}
  return {index:[...index.entries()]};
}
