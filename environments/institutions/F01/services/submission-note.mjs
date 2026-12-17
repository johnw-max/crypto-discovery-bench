export function process(input, parents) {
  const g=parents["filing-gate"], observed=parents["desk-observed"];
  return {batch:observed.controlBatch,state:g.state,label:g.label,observedDispatch:observed.observedDispatch,labelAgrees:g.label===observed.observedLabel};
}
