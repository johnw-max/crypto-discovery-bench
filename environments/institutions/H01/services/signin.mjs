export function process({context}) {
  return { scans: [...new Set(context.entered.map(row=>JSON.stringify(row)))] };
}
