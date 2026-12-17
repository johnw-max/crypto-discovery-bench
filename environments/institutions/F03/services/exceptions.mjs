export function process(input, parents) {
  const indexes = [];
  const open = parents["leg-match"].rows.flatMap((r, index) => {
  const reason=r.count!==1||r.timely>1?"duplicate":r.cutoff||r.final&&!r.timely?"after-cutoff":r.timely?null:
  r.exact?"provisional":r.seen?"cash-details-differ":"cash-unavailable";
    if (reason === null) return [];
    indexes.push(index);
    return [{ order: r.order, reason }];
  });
  return { open, indexes };
}
