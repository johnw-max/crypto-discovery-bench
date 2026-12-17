export function process(input, parents) {
  const r=parents["shore-routes"], map=new Map(r.routes.map(([region,terminal,label,queue])=>[JSON.stringify([region,terminal]),{label,queue}]));
  const packages=parents["edge-uploads"].packages;
  return {foreign:packages.filter(p=>p.region!==r.region).length,
   rows:packages.filter(p=>p.region===r.region).map(p=>({...p,route:map.get(JSON.stringify([p.region,p.connectionRecord?.terminal]))??null,formatOk:p.format===r.format}))};
}
