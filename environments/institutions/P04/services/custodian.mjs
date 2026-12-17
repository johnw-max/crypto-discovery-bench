export function process({context}) {
  return {closed:context.seals.map(row=>JSON.stringify(row)), verifiedBody:context.attested.map(row=>JSON.stringify(row))};
}
