export function process(_,p) {
  return {sealed:p["open-window"].eligible.filter(r=>p.custodian.closed.includes(JSON.stringify([r.domain,r.receipt,r.content]))),
    reliable:p["open-window"].reliable};
}
