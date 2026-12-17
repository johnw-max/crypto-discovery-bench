export function process(_,p) {
  const m=p.manifest, w=p.scope;
  const selected=p["read-journal"].events.filter(([t,v,c,r])=>t>=w.from && t<=w.at && v===m.volume && c===m.copy && r===m.rev);
  return {selected};
}
