export function process(_,p) {
  const pass=p["dispatch-pass"], book=p["shelf-book"];
  return {sameLibrary:pass.library===book.library, youngerThanExpiry:book.at<pass.expires,
    validAtDesk:book.reportedVerification===true && p["expiry-partition"].indexMatches};
}
