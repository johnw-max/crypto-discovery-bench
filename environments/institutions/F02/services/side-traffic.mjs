export function process(input, parents) {
  const wait=new Set(parents["clearing-work"].waits.map(r=>JSON.stringify([r.channel,r.queue,r.id])));
  return {offQueue:parents.dedupe.keys.filter(([key])=>!wait.has(key)).length, invalid:parents.dedupe.invalid, repeats:parents.dedupe.duplicates};
}
