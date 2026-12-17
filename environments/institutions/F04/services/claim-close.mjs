export function process(input, parents) {
  const r=parents["proof-report"];
  const observed = input.receipt.matched;
  const receiptAgrees = r.matches.length === observed.length && r.matches.every(
    (row, index) => ["document", "profile", "algorithm"].every(key => row[key] === observed[index][key])
  );
  return {...r,open:parents["unmatched-claims"].open,invalid:parents["caller-split"].invalid,receiptAgrees};
}
