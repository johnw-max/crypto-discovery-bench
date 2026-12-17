export function process(_,p) {
  const {sameLibrary,youngerThanExpiry,validAtDesk}=p["pass-scope"];
  const seat=p["old-seat"], release=p["release-merge"];
  let transaction="keep_existing_reservation";
  if (!sameLibrary || !youngerThanExpiry || !validAtDesk) transaction="refuse_pass";
  else if (seat.mayStart) transaction="reserve";
  else if (seat.nextEdition && release.reference) transaction="replace_reservation";
  else if (!seat.old) transaction="check_earlier_reservation";
  return {transaction, cancellation:transaction==="replace_reservation" ? release.reference : null, custodyTransferred:false};
}
