export function process(input, parents) {
  return {desktop:input.context.desktop,cache:[...new Set(input.context.cache)]};
}
