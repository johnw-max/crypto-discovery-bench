export function process(_,p) {
  const edition=p["current-edition"];
  return {accepted:edition.loadVerified, shipments:edition.current.map(b=>({
    carrier:b.carrier,bill:b.bill,edition:b.edition,conflict:b.conflict??false,
    date:b.conflict?null:p["formal-take"].exact[JSON.stringify([b.carrier,b.bill,b.edition,b.manifest])]??null
  }))};
}
