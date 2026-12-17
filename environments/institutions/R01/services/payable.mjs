export function process(_,{"merchant-net":m}) {
  const net=m.accounts.map(a=>[a.merchant,a.receipts-a.debits]);
  return {batch:m.batch,cents:net.reduce((sum,[,v])=>sum+Math.max(0,v),0),carried:Object.fromEntries(net.filter(([,v])=>v<0))};
}
