export function process(_,p) {
  const r=p["cold-hold"];
  return {lot:p.logger.lot, queue:r.queue, temperatures:r.faults, slip:r.slip, settled:false};
}
