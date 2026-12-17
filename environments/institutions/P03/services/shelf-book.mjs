export function process({context}) {
  return {active:context.active, library:context.library, at:context.asOf,
    reportedVerification:context.verified, registration:context.reservationRegistration ?? null};
}
