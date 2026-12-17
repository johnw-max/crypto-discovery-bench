export function process(_,p) {
  const old=p["prior-lock"], row=p["former-holds"].releases[old.receipt];
  return {order:old.order, released:old.matches && row?.order===old.order && row?.reservation===old.prior};
}
