export function process({context}) {
  return {scope:context.approved, time:context.asOf, signed:context.intakeSignatureCheck};
}
