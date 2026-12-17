export function process(input, parents) {
  const p=parents["stage-notice"], time=parents["access-window"].at;
  const times=parents["isolation-read"].readbacks.filter(r=>r.ok===true&&p.at<=r.time&&r.time<=time&&Object.entries(p.staged).every(([k,v])=>r[k]===v)).map(r=>r.time).sort();
  return {times,target:p.staged,asOf:time};
}
