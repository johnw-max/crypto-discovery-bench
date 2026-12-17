export function process(_,p) {
  const decision=p["decision-scope"], rule=p["certificate-rule"], row=decision.item;
  let lane="refer";
  if (decision.chronologyIntact && row) {
    if (row.key[4]==="hold") lane="hold";
    else if (row.key[4]==="open" && row.people.length>=rule.minApprovers) lane=row.key[7]==="true"?"copy_permitted":"reading_only";
  }
  return {lane,serial:decision.serial,originalsRemainSealed:rule.originalsRemainSealed};
}
