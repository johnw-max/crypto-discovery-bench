export function process(input, parents) {
  const j=parents["closing-journal"], r=j.receipt;
  return {batch:j.batch,checked:r!==null && Number.isSafeInteger(r.verificationNumber) && !!r.label,label:r?.label??null};
}
