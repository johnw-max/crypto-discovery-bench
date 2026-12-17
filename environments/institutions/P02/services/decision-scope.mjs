export function process(_,p) {
  const desk=p.registrations, history=p["parse-history"];
  const candidates=history.stable.filter(x=>x.time<=desk.asof && x.key[6]==="true" && JSON.stringify(x.key.slice(0,3))===JSON.stringify(desk.scope));
  const serial=candidates.length ? Math.max(...candidates.map(x=>x.key[3])) : null;
  const competing=candidates.filter(x=>x.key[3]===serial);
  return {chronologyIntact:history.verifiedHistory, serial, item:competing.length===1 ? competing[0] : null};
}
