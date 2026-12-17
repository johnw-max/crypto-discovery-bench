export function process({context}) {
  return {replies:context.foreignReplies, registration:context.relayRegistration ?? null};
}
