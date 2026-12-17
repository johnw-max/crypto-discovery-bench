export function process({context}) {
  return {scope:context.snapshot, rows:context.rows};
}
