export function process(input, parents) {
  const {copy}=parents["copy-selector"];return {anchored:copy===null?null:parents["witness-store"].witnesses.includes(copy.witness)};
}
