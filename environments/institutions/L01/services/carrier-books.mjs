export function process({context}) {
  return {events:context.receipts.map(([at,carrier,bill,edition,manifest,action,lane])=>({at,carrier,bill,edition,manifest,action,lane}))};
}
