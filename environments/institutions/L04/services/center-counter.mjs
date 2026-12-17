export function process({context}) {
  return {receipts:context.receipts.map(([time,lane,bill,units,total])=>({time,lane,bill,units,total}))};
}
