export function process(_,p) {
  const [district,month,applicant,edition]=p["case-relay"].key, scope=p["local-roster"].scope;
  const within=Boolean(applicant) && Array.isArray(scope) && scope[3]===true && scope[0]===district && scope[1]===month && scope[2]===edition && Number.isInteger(edition) && edition>0;
  return {within, exact:within ? p["local-roster"].rows.filter(row=>JSON.stringify(row)===JSON.stringify(p["case-relay"].key)).length : null};
}
