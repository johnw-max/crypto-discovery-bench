type Transfer = { estate:string, lane:string, tx:string, context:string, epoch:number };
export function accept(t:Transfer, local:Map<string,number>) {
  const key = JSON.stringify([t.estate, t.lane, t.context]);
  const current = local.get(key);
  if (current === undefined) return "no record";
  return t.epoch === current ? "accepted" : "rejected context epoch mismatch";
}
