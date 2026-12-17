export function process({context}) {
  return {from:context.required[0],until:context.required[1],low:context.range_celsius[0],high:context.range_celsius[1]};
}
