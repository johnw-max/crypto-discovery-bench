export function process(_,p) {
  const {formal,trainingCount}=p.cancellation;
  const {old}=p["old-seat"];
  const matching=formal.filter(r=>JSON.stringify(r.book)===JSON.stringify(old));
  return {reference:matching.length===1 ? matching[0].id : null, competing:matching.length>1, trainingCount};
}
