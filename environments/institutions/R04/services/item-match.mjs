export function process(_, { intake, custody }) {
  return {
    report: intake.report, case: custody.case, photo: custody.photo,
    sameCase: intake.case === custody.case,
    sameObject: intake.object === custody.object,
    verification: intake.status
  };
}
