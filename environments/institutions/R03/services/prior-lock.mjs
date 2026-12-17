export function process(_,p) {
  const m=p["route-move"].move, actual=p["former-holds"].prior[m.order]??null;
  return {order:m.order, prior:actual, receipt:m.release, matches:actual!==null && m.origin_reservation===actual};
}
