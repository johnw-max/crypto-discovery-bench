export function process({context}) {
  return {requests:context.requests, editions:context.ticket_editions};
}
