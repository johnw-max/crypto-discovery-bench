export function process(_,p) {
  const joined=p["receipt-match"];
  return {lookupStatus:joined.accepted?"ready":"verify_issuer_index",
    hold:joined.shipments.filter(s=>!s.date || s.conflict).map(s=>[s.carrier,s.bill])};
}
