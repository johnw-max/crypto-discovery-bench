export function process(_,p) {
  const q=p["signature-queue"], policy=p["channel-policy"];
  return {queue:q.lane,carried:q.pay.carried,positiveTotal:q.pay.cents,bankAuthorization:policy.bankAuthorization,transportCanAuthorize:policy.transportCanAuthorize};
}
