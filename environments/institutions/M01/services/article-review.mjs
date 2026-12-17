export function process(input, parents) {
  const a=parents["tool-identity"].article;
  const signed=a===null?[]:parents["qa-book"].register[a]??[];
  return {article:a,signed,missing:parents["line-plan"].required.filter(role=>!signed.includes(role))};
}
