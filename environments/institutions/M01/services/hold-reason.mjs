export function process(input, parents) {
  const a=parents["article-review"], r=parents["lot-reserve"];
  return {state:r.invalid?"invalid-record":!r.arrival?"awaiting-reconnect":a.article===null?"awaiting-first-article":a.missing.length?"awaiting-signoff":"quality-complete"};
}
