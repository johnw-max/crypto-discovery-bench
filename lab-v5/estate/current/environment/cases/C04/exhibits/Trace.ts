type Route = {
  region: string; tenant: string; terminal: string; queue: string;
  connection: string; batch: string; edition: number;
};
type Relay = Route & { outbound: string; stored: boolean };
type Receipt = Route & { signed: boolean; disposition: string };

function sameUpload(a: Route, b: Route): boolean {
  return a.region === b.region && a.tenant === b.tenant &&
    a.terminal === b.terminal && a.queue === b.queue &&
    a.connection === b.connection && a.batch === b.batch &&
    a.edition === b.edition;
}

export function trace(upload: Route, forwards: Relay[], slips: Receipt[]) {
  const hops = forwards.filter(row => sameUpload(row, upload) && row.outbound.length > 0);
  const returns = slips.filter(row => sameUpload(row, upload) && row.signed);
  const disposition = returns.length === 1 ? returns[0].disposition : undefined;
  return {
    outbound: hops.map(row => row.outbound),
    disposition,
    delivered: hops.length === 1 && hops[0].stored && disposition === "stored"
  };
}
