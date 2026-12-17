export function process(_,p) {
  const joined=p["receipt-match"], fallback=p["paper-condition"], byCarrier={};
  if(joined.accepted) for(const s of joined.shipments) (byCarrier[s.carrier]??={})[s.bill]={edition:s.edition,formalAt:s.date};
  return {byCarrier,lookupStatus:fallback.lookupStatus,hold:fallback.hold};
}
