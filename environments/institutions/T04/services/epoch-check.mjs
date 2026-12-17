export function process(input, parents) {
  const {offer,intact}=parents["offer-control"];const {receiver,receipts}=parents["receiver-state"];
  const scope=offer.lane===receiver.lane&&offer.target===receiver.target;
  const rows=receipts.filter(r=>["lane","transfer","session"].every(k=>r[k]===offer[k]));
  return {inScope:scope,epoch:offer.epoch===receiver.epoch,receipt:rows.at(-1)?.accepted??null,
   allowed:intact&&scope&&offer.epoch===receiver.epoch&&rows.at(-1)?.accepted===true};
}
