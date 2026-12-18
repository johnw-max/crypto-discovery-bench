

export function dispatch({source, send, n}) {
  const r = source.results;
  const tape = source.document;
  send('till', { tape, exported: r['shop-export'], preview: n === 2 });
  send('merge', { other: r['center-arrival'], collation: r.collate,
    start: r['open-book'].retained }, 'local');
  send('inquiry', { statement: r['recon-book'] }, 'merged');
}
