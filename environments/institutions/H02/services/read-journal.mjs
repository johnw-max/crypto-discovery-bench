export function process({context}) {
  return {events:context.reads.filter(row=>row[6]==="read")};
}
