export function process(input, parents) {
  const {dispatch,lastReceipt}=input.receipt;
  return {controlBatch:parents["report-control"].batch,observedDispatch:dispatch, observedLabel:lastReceipt};
}
