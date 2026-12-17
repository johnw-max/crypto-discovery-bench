export function process(_, {manifest:m,policy:p}) {
  const a=p.scope;
  return {from:a.from,at:p.time, allowed:p.signed===true && p.time>=a.from && p.time<=a.until && a.volume===m.volume && a.copy===m.copy && a.revision===m.rev};
}
