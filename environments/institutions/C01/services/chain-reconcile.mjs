export function process(input, parents) {
  const {copy}=parents["copy-selector"];return {chain:copy?.chain??null, trusted:copy===null?null:copy.chain===parents["chain-register"].trusted};
}
