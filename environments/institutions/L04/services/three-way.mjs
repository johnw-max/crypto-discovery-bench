export function process(_,p) {
  const a=p["area-collate"], countKey=x=>JSON.stringify(Object.entries(x).sort());
  return {matches:Object.entries(p["target-manifest"].expected).map(([bill,want])=>{
    const counts=a.counts[bill]??{};
    const receipt=p["center-counter"].receipts.filter(r=>r.lane==="desk" && r.bill===bill).sort((a,b)=>a.time.localeCompare(b.time)).at(-1);
    const recordsMatch=a.valid && !a.conflicts.includes(bill) && countKey(counts)===countKey(want);
    const receiptMatches=Boolean(receipt && JSON.stringify([...receipt.units].sort())===JSON.stringify(Object.keys(want).sort()) &&
      receipt.total===Object.values(want).reduce((sum,n)=>sum+n,0));
    return {bill,counts, recordsMatch, receiptMatches, receivedAt:receipt?.time??null};
  })};
}
