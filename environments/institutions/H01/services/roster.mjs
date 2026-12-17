export function process({context}) {
  return { editions: Object.fromEntries(context.schedule.map((row)=>[JSON.stringify(row.slice(0,3)),row[3]])) };
}
