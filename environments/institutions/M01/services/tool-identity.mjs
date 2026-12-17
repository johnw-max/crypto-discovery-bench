export function process(input, parents) {
  const r=parents["gauge-frame"],s=parents["line-plan"];
  const eligible=r.body?.line===s.line&&r.body?.package===s.permittedPackage;
  return {eligibility:eligible,reconnected:eligible&&!!r.body?.reconnectAt,article:r.body?.inspection??null,intact:r.intact};
}
