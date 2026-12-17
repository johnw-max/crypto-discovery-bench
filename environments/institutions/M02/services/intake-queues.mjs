export function process(input, parents) {
  const cycle=parents["cycle-control"].cycle;
  return {rows:parents["sensor-intake"].valid.map(r=>({...r,segment:r.channel!=="field"?"non-billing":r.cycle<cycle?"late":r.cycle>cycle?"future":"current"}))};
}
