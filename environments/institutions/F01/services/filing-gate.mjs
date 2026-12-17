export function process(input, parents) {
  const s=parents["station-check"], r=parents["response-desk"], d=parents["replay-counter"];
  return {state:!r.sameBatch?"unrelated-batch":!s.checked?"receipt-unchecked":d.duplicate?"reply-ambiguous":!d.available?"reply-unseen":"ready",label:s.label};
}
