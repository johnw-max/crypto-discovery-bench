export function process(input, parents) {
  return {rows:parents["match-current"].rows.map(r=>{const [reply]=r.matches;
   return {batch:r.batch,currency:r.currency,amount:r.amount,older:r.older,
   state:!r.intact?"integrity-error":!reply?"unseen":r.matches.length!==1?"ambiguous":reply.state!=="approved"?"receipt-only":
   reply.amount!==r.amount?"amount-conflict":"balanced"};})};
}
