export function process(input, parents) {
  const {offer}=parents["offer-control"],book=parents["charge-archive"];
  const bills=new Map(book.charges.filter(r=>r.lane===offer.lane&&r.session===offer.session).map(r=>[r.id,r]));
  return {effective:[...bills.values()].filter(r=>r.state==="effective").map(r=>r.id).sort(),
   reversing:[...bills.values()].filter(r=>r.action==="reversal requested").map(r=>r.id).sort(),
   signoffs:book.signoffs,dual:book.signoffs?.includes("P")===true&&book.signoffs.includes("Q")};
}
