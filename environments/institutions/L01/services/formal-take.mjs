export function process(_,{"carrier-books":p}) {
  const exact={};
  for(const row of p.events) {
    if(row.lane!=="desk" || row.action!=="take") continue;
    const key=JSON.stringify([row.carrier,row.bill,row.edition,row.manifest]);
    if(!exact[key] || exact[key]>row.at) exact[key]=row.at;
  }
  return {exact};
}
