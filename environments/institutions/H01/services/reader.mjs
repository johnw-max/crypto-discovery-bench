export function process({document}) {
  const {campus,date,session,revision,ticket,trustsIssuer,reader} = document;
  return {scope:[campus,date,session],revision,ticket,trustsIssuer,reader};
}
