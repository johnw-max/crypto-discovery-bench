export function process(input, parents) {
  const k=(r,q,c,b)=>JSON.stringify([r,q,c,b]);const book=new Map(parents["dispatch-book"].rows.map(([r,q,c,b,serial,method])=>[k(r,q,c,b),{serial,method}]));
  return {rows:parents["terminal-lookup"].rows.map(p=>({...p,outbound:book.get(k(p.region,p.route?.queue,p.connection,p.batch))??null}))};
}
