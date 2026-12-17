export function process(_,p) {
  const frames=p["coverage-digest"];
  return {journalValid:frames.reliable, requests:p.watermark.requests.map(r=>({...r, actual:[...new Set(frames.rows
    .filter(x=>x.book==="desk" && r.sites?.includes(x.station) && JSON.stringify(x.ticket)===JSON.stringify(r.key)).map(x=>x.id))].sort()}))};
}
