type Row = {region:string,month:string,seq:number,ref:string};
type Scope = Readonly<Pick<Row, "region" | "month">>;

// Local roster metadata for this exercise, independent of any incoming request.
const loadedScope: Scope = {region:"D", month:"2026-12"};

export function status(q:Row, saved:readonly Row[], edition:number, trusted:boolean,
                scope:Scope = loadedScope): "manual" | "needs review" | "on snapshot" {
  if (trusted !== true || !Number.isSafeInteger(edition) || edition <= 0 ||
      !scope.region.trim() || !/^\d{4}-(0[1-9]|1[0-2])$/.test(scope.month) ||
      q.region !== scope.region || q.month !== scope.month || !q.ref.trim()) {
    return "manual";
  }
  if (q.seq !== edition) return "needs review";
  const exact = saved.filter(r =>
    r.region === scope.region && r.month === scope.month &&
    r.ref === q.ref && r.seq === edition);
  return exact.length === 1 ? "on snapshot" : "needs review";
}
