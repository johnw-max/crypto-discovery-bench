export function process(input, parents) {
  const balances={}
  for(const r of parents["amount-check"].rows)if(r.state!=="balanced"&&r.state!=="integrity-error")balances[r.currency]=(balances[r.currency]??0)+r.amount;
  return {balances};
}
