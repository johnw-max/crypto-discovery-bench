export function process(_,p) {
  const west=p["index-label"], seen=new Map(), conflicts=new Set(), counts={};
  for(const [zone,serial,bill,unit,quantity] of [...west.rows,...p["east-ledger"].rows]) {
    const key=JSON.stringify([zone,serial]), row=[bill,unit,quantity], prior=seen.get(key);
    if(prior && JSON.stringify(prior)!==JSON.stringify(row)) {conflicts.add(prior[0]);conflicts.add(bill);}
    else seen.set(key,row);
  }
  for(const [bill,unit,quantity] of seen.values()) {
    const totals=counts[bill]??={};totals[unit]=(totals[unit]??0)+quantity;
  }
  return {counts,conflicts:[...conflicts],valid:west.valid};
}
