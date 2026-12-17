export function process(_,{"share-book":book}) {
  const accounts=new Map();
  for(const {merchant,amount} of book.rows) {
    const a=accounts.get(merchant)??{merchant,receipts:0,debits:0,count:0};
    a.receipts+=Math.max(0,amount); a.debits+=Math.max(0,-amount); a.count++; accounts.set(merchant,a);
  }
  return {batch:book.batch, accounts:[...accounts.values()].sort((a,b)=>a.merchant.localeCompare(b.merchant))};
}
