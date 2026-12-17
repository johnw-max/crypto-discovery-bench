export function process({document}) {
  const d=document;
  return {key:[d.district,d.month,d.applicant,d.edition], channel:d.channel, time:d.time, reference:d.caseKey};
}
