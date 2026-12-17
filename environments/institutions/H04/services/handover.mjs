export function process(_,p) {
  const encoded=p["sequence-frame"], o=p.outbound;
  const publishable=encoded.frameMatches && encoded.bodyMatches && !o.conflicted;
  return {latestSequence:p["max-register"].sequence, action:publishable ? o.status : null,
    review:!publishable || o.status===null, sequenceConflicted:o.conflicted};
}
