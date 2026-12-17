export function process(_,p) {
  const a=p.authorizers, reg=p["copy-registry"];
  const decision=a.lane==="copy_permitted" ? reg.code ? "prepare_copy_certificate" : "refer" : a.lane;
  return {decision,serial:a.serial,registration:decision==="prepare_copy_certificate" ? reg.code : null,originalsRemainSealed:a.originalsRemainSealed};
}
